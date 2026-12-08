/*
 * Copyright 2002-present the original author or authors.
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
package org.springframework.http.codec.xml;

import java.nio.charset.StandardCharsets;
import java.util.Collections;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

import org.springframework.core.ResolvableType;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.testfixture.io.buffer.AbstractLeakCheckingTests;
import org.springframework.web.testfixture.xml.Pojo;

/**
 * {@link Jaxb2XmlDecoder#setMaxInMemorySize(int)} applied to one aggregated element.
 */
class Jaxb2XmlDecoderLimitTests extends AbstractLeakCheckingTests {

	private static final String FOO = "f".repeat(40);

	private static final String BAR = "b".repeat(40);


	@Test
	void decodeRootElementBeyondMaxInMemorySize() {
		Jaxb2XmlDecoder decoder = new Jaxb2XmlDecoder();
		decoder.setMaxInMemorySize(64);
		Flux<Object> output = decoder.decode(pojoInFourBuffers(), ResolvableType.forClass(Pojo.class), null, Collections.emptyMap());

		StepVerifier.create(output)
				.expectError(DataBufferLimitException.class)
				.verify();
	}

	@Test
	void decodeRootElementWithinMaxInMemorySize() {
		Jaxb2XmlDecoder decoder = new Jaxb2XmlDecoder();
		decoder.setMaxInMemorySize(256);
		Flux<Object> output = decoder.decode(pojoInFourBuffers(), ResolvableType.forClass(Pojo.class), null, Collections.emptyMap());

		StepVerifier.create(output)
				.expectNext(new Pojo(FOO, BAR))
				.expectComplete()
				.verify();
	}

	private Flux<DataBuffer> pojoInFourBuffers() {
		return Flux.just("<pojo>", "<foo>" + FOO + "</foo>", "<bar>" + BAR + "</bar>", "</pojo>").map(this::buffer);
	}

	private DataBuffer buffer(String value) {
		byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
		DataBuffer buffer = this.bufferFactory.allocateBuffer(bytes.length);
		buffer.write(bytes);
		return buffer;
	}

}
