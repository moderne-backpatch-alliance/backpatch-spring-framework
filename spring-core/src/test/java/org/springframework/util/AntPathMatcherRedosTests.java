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

package org.springframework.util;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that {@link AntPathMatcher} aborts a pattern with repeated wildcard
 * groups against a path it cannot match, instead of backtracking without bound.
 */
class AntPathMatcherRedosTests {

	private static final int TIMEOUT_SECONDS = 10;

	private final AntPathMatcher pathMatcher = new AntPathMatcher();


	@Test
	void matchAbortsInsteadOfBacktrackingCatastrophically() throws Exception {
		String pattern = "/x/" + "*a".repeat(12) + "*b";
		String path = "/x/" + "a".repeat(40);

		assertThat(matchWithin(pattern, path))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Too many character access attempts");
	}

	@Test
	void ordinaryPatternsAreUnaffected() {
		assertThat(this.pathMatcher.match("/static/**", "/static/css/app.css")).isTrue();
		assertThat(this.pathMatcher.match("/static/*.css", "/static/app.css")).isTrue();
		assertThat(this.pathMatcher.match("/static/*.css", "/static/app.js")).isFalse();
		assertThat(this.pathMatcher.match("/x/{name}.css", "/x/app.css")).isTrue();
	}


	private Throwable matchWithin(String pattern, String path) throws Exception {
		ExecutorService executor = Executors.newSingleThreadExecutor(runnable -> {
			Thread thread = new Thread(runnable, "ant-path-matcher-redos");
			thread.setDaemon(true);
			return thread;
		});
		try {
			Future<Throwable> outcome = executor.submit(() -> {
				try {
					this.pathMatcher.match(pattern, path);
					return null;
				}
				catch (Throwable ex) {
					return ex;
				}
			});
			return outcome.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
		}
		finally {
			executor.shutdownNow();
		}
	}

}
