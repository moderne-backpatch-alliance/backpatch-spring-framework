/*
 * Copyright 2002-2026 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.http.codec.multipart;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.junit.Test;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.core.ResolvableType;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ReactiveHttpInputMessage;
import org.springframework.http.codec.HttpMessageReader;
import org.springframework.lang.Nullable;
import org.springframework.mock.http.server.reactive.test.MockServerHttpRequest;
import org.springframework.util.MultiValueMap;

import static org.junit.Assert.*;

/**
 * Tests that {@link MultipartHttpMessageReader#readMono} deletes the temp files
 * of parts in a collected map that is discarded before it is delivered.
 *
 * @author Backpatch Alliance
 */
public class MultipartTempFileDiscardTests {

	@Test
	public void discardedPartMapDeletesTempFiles() throws IOException {
		Path first = createTempFile();
		Path second = createTempFile();
		MultipartHttpMessageReader reader = new MultipartHttpMessageReader(partReaderEmitting(
				Flux.concat(Flux.just(filePart("first", first), filePart("second", second)), Flux.never())));

		Disposable subscription = reader
				.readMono(ResolvableType.forClass(Part.class), request(), Collections.emptyMap())
				.subscribe();

		assertTrue("parts parsed before cancellation", Files.exists(first));
		subscription.dispose();

		assertFalse("temp file of discarded part", Files.exists(first));
		assertFalse("temp file of discarded part", Files.exists(second));
	}

	@Test
	public void failedPartMapDeletesTempFiles() throws IOException {
		Path file = createTempFile();
		MultipartHttpMessageReader reader = new MultipartHttpMessageReader(partReaderEmitting(
				Flux.concat(Flux.just(filePart("first", file)), Flux.error(new IllegalStateException("boom")))));

		try {
			reader.readMono(ResolvableType.forClass(Part.class), request(), Collections.emptyMap()).block();
			fail("expected the part reader's error");
		}
		catch (IllegalStateException ex) {
			// expected
		}

		assertFalse("temp file of a part in a failed map", Files.exists(file));
	}

	@Test
	public void deliveredPartMapKeepsTempFiles() throws IOException {
		Path file = createTempFile();
		MultipartHttpMessageReader reader = new MultipartHttpMessageReader(
				partReaderEmitting(Flux.just(filePart("first", file))));

		MultiValueMap<String, Part> parts = reader
				.readMono(ResolvableType.forClass(Part.class), request(), Collections.emptyMap())
				.block();

		try {
			assertNotNull(parts);
			assertNotNull(parts.getFirst("first"));
			assertTrue("temp file of a delivered part", Files.exists(file));
		}
		finally {
			Files.deleteIfExists(file);
		}
	}


	private static Path createTempFile() throws IOException {
		Path file = Files.createTempFile("spring-multipart-discard", ".tmp");
		Files.write(file, "content".getBytes(StandardCharsets.UTF_8));
		return file;
	}

	private static Part filePart(String name, Path file) {
		HttpHeaders headers = new HttpHeaders();
		headers.setContentDispositionFormData(name, file.getFileName().toString());
		return new TempFilePart(name, headers, file);
	}

	private static ReactiveHttpInputMessage request() {
		return MockServerHttpRequest.post("/")
				.contentType(MediaType.MULTIPART_FORM_DATA)
				.body(Flux.empty());
	}

	private static HttpMessageReader<Part> partReaderEmitting(Flux<Part> parts) {
		return new HttpMessageReader<Part>() {

			@Override
			public List<MediaType> getReadableMediaTypes() {
				return Collections.singletonList(MediaType.MULTIPART_FORM_DATA);
			}

			@Override
			public boolean canRead(ResolvableType elementType, @Nullable MediaType mediaType) {
				return true;
			}

			@Override
			public Flux<Part> read(ResolvableType elementType, ReactiveHttpInputMessage message,
					Map<String, Object> hints) {
				return parts;
			}

			@Override
			public Mono<Part> readMono(ResolvableType elementType, ReactiveHttpInputMessage message,
					Map<String, Object> hints) {
				return parts.next();
			}
		};
	}


	private static class TempFilePart implements Part, Disposable {

		private final String name;

		private final HttpHeaders headers;

		private final Path file;

		TempFilePart(String name, HttpHeaders headers, Path file) {
			this.name = name;
			this.headers = headers;
			this.file = file;
		}

		@Override
		public String name() {
			return this.name;
		}

		@Override
		public HttpHeaders headers() {
			return this.headers;
		}

		@Override
		public Flux<DataBuffer> content() {
			return Flux.empty();
		}

		@Override
		public void dispose() {
			try {
				Files.deleteIfExists(this.file);
			}
			catch (IOException ex) {
				throw new IllegalStateException(ex);
			}
		}
	}

}
