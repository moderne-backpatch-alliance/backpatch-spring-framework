/*
 * Copyright 2002-2023 the original author or authors.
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

package org.springframework.web.servlet.function;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.handler.PathPatternsTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;

/**
 * @author Arjen Poutsma
 */
class PathResourceLookupFunctionTests {

	@Test
	void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isPresent();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/child/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isPresent();

		File expected = new ClassPathResource("org/springframework/web/servlet/function/child/response.txt").getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void notFound() {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/foo.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isNotPresent();
	}

	@Test
	void doesNotServeResourceOutsideFileSystemLocation(@TempDir Path root) throws Exception {
		Path served = layout(root);
		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new FileSystemResource(served + "/"));

		ServerRequest request = initRequest("GET", "/resources/sub%2f%2f..%2f..%2fsecret.txt");
		assertThat(function.apply(request)).isNotPresent();
	}

	@Test
	void servesResourceInsideFileSystemLocation(@TempDir Path root) throws Exception {
		Path served = layout(root);
		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new FileSystemResource(served + "/"));

		Optional<Resource> result = function.apply(initRequest("GET", "/resources/sub/index.txt"));
		assertThat(result).isPresent();
		assertThat(result.get().getFile()).isEqualTo(served.resolve("sub/index.txt").toFile());
	}

	private static final List<String> TRAVERSAL_PAYLOADS = List.of(
			"/resources/public/../secret.txt",
			"/resources/public/..%2fsecret.txt",
			"/resources/public/..//secret.txt",
			"/resources/public/.././secret.txt",
			"/resources/public/%2e%2e/secret.txt",
			"/resources/public/%2e%2e%2fsecret.txt",
			"/resources/public/%2E%2E/secret.txt",
			"/resources/public/.%2e/secret.txt",
			"/resources/public/%2e./secret.txt");

	// No trailing slash: createRelative then resolves against the location's parent.
	@Test
	void doesNotServeResourceOutsideLocationWithoutTrailingSlash(@TempDir Path root) throws Exception {
		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new FileSystemResource(layout(root).toString()));

		assertAll(TRAVERSAL_PAYLOADS.stream().map(payload -> () ->
				assertThat(function.apply(initRequest("GET", payload)))
						.as("payload %s must not resolve a resource", payload)
						.isNotPresent()));
	}

	private static Path layout(Path root) throws Exception {
		Files.write(root.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path served = Files.createDirectory(root.resolve("public"));
		Path sub = Files.createDirectory(served.resolve("sub"));
		Files.write(sub.resolve("index.txt"), "public".getBytes(StandardCharsets.UTF_8));
		return served;
	}

	@Test
	void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		ServerRequest request = initRequest("GET", "/resources/foo");

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result).isPresent();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}

	private ServerRequest initRequest(String httpMethod, String requestUri) {
		return new DefaultServerRequest(
				PathPatternsTestUtils.initRequest(httpMethod, requestUri, true),
				Collections.emptyList());
	}

}
