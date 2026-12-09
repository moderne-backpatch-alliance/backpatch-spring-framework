/*
 * Copyright 2002-2016 the original author or authors.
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

package org.springframework.web.reactive.function.server;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;

/**
 * @author Arjen Poutsma
 */
public class PathResourceLookupFunctionTests {

	private static final List<String> TRAVERSAL_PAYLOADS = Arrays.asList(
			"/resources/public/../secret.txt",
			"/resources/public/..%2fsecret.txt",
			"/resources/public/..//secret.txt",
			"/resources/public/.././secret.txt",
			"/resources/public/%2e%2e/secret.txt",
			"/resources/public/%2e%2e%2fsecret.txt",
			"/resources/public/%2E%2E/secret.txt",
			"/resources/public/.%2e/secret.txt",
			"/resources/public/%2e./secret.txt");

	@Rule
	public final TemporaryFolder root = new TemporaryFolder();

	@Test
	public void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction
				function = new PathResourceLookupFunction("/resources/**", location);
		MockServerRequest request = MockServerRequest.builder()
				.uri(new URI("http://localhost/resources/response.txt"))
				.build();
		Mono<Resource> result = function.apply(request);

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return expected.equals(resource.getFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

	@Test
	public void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		MockServerRequest request = MockServerRequest.builder()
				.uri(new URI("http://localhost/resources/child/response.txt"))
				.build();
		Mono<Resource> result = function.apply(request);
		String path = "org/springframework/web/reactive/function/server/child/response.txt";
		File expected = new ClassPathResource(path).getFile();
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return expected.equals(resource.getFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

	@Test
	public void notFound() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		MockServerRequest request = MockServerRequest.builder()
				.uri(new URI("http://localhost/resources/foo"))
				.build();
		Mono<Resource> result = function.apply(request);
		StepVerifier.create(result)
				.expectComplete()
				.verify();
	}

	// No trailing slash: createRelative then resolves against the location's parent.
	@Test
	public void doesNotServeResourceOutsideLocationWithoutTrailingSlash() throws Exception {
		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new FileSystemResource(layout().toString()));

		for (String payload : TRAVERSAL_PAYLOADS) {
			MockServerRequest request = MockServerRequest.builder()
					.uri(new URI("http://localhost" + payload))
					.build();
			StepVerifier.create(function.apply(request))
					.as("payload " + payload + " must not resolve a resource")
					.expectComplete()
					.verify();
		}
	}

	@Test
	public void servesResourceInsideLocationWithoutTrailingSlash() throws Exception {
		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new FileSystemResource(layout().toString()));
		MockServerRequest request = MockServerRequest.builder()
				.uri(new URI("http://localhost/resources/public/served.txt"))
				.build();

		StepVerifier.create(function.apply(request))
				.expectNextCount(1)
				.expectComplete()
				.verify();
	}

	private Path layout() throws IOException {
		Path rootDir = this.root.getRoot().toPath();
		Files.write(rootDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path served = Files.createDirectory(rootDir.resolve("public"));
		Files.write(served.resolve("served.txt"), "served".getBytes(StandardCharsets.UTF_8));
		return served;
	}

}