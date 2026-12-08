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

package org.springframework.expression.spel;

import java.lang.reflect.Field;

import org.junit.jupiter.api.Test;

import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests that a parsed {@code matches} expression keeps a bounded cache of
 * compiled patterns when it is evaluated with many distinct regexes.
 */
class SpelPatternCacheTests {

	private final SpelExpressionParser parser = new SpelExpressionParser();

	private final StandardEvaluationContext context = new StandardEvaluationContext();


	// Reads the cache size reflectively and spells out 256: the bound and its
	// constant live in OperatorMatches, so a reference would not compile before the fix.
	@Test
	void regexPatternCacheIsBounded() throws Exception {
		Expression expression = this.parser.parseExpression("#s matches #r");
		this.context.setVariable("s", "abc");
		for (int i = 0; i < 1000; i++) {
			this.context.setVariable("r", "a" + i + "bc.*");
			expression.getValue(this.context, Boolean.class);
		}
		assertThat(patternCacheSize(expression)).isLessThanOrEqualTo(256);
	}

	@Test
	void matchesOperatorIsUnaffected() {
		this.context.setVariable("s", "abc");
		this.context.setVariable("r", "a.c");
		Expression expression = this.parser.parseExpression("#s matches #r");
		assertThat(expression.getValue(this.context, Boolean.class)).isTrue();
	}

	@Test
	void overlongRegexIsStillRejected() {
		this.context.setVariable("s", "abc");
		this.context.setVariable("r", "a".repeat(1001));
		Expression expression = this.parser.parseExpression("#s matches #r");
		assertThatExceptionOfType(SpelEvaluationException.class)
				.isThrownBy(() -> expression.getValue(this.context, Boolean.class))
				.satisfies(ex -> assertThat(ex.getMessageCode()).isEqualTo(SpelMessage.MAX_REGEX_LENGTH_EXCEEDED));
	}


	private static int patternCacheSize(Expression expression) throws Exception {
		Field astField = SpelExpression.class.getDeclaredField("ast");
		astField.setAccessible(true);
		Object ast = astField.get(expression);
		Field cacheField = ast.getClass().getDeclaredField("patternCache");
		cacheField.setAccessible(true);
		Object cache = cacheField.get(ast);
		return (int) cache.getClass().getMethod("size").invoke(cache);
	}

}
