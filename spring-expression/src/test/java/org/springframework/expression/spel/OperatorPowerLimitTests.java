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
package org.springframework.expression.spel;

import org.junit.jupiter.api.Test;

import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * The default limit on the result size of SpEL {@code BigInteger} and {@code BigDecimal} power operations.
 */
class OperatorPowerLimitTests {

	private final SpelExpressionParser parser = new SpelExpressionParser();

	private final StandardEvaluationContext context = new StandardEvaluationContext();


	@Test
	void bigIntegerPowerBeyondDefaultLimitIsRefused() {
		assertThatExceptionOfType(SpelEvaluationException.class)
				.isThrownBy(() -> evaluate("T(java.math.BigInteger).valueOf(2) ^ 2000000"))
				.withMessageContaining("exceeding the configured maximum");
	}

	@Test
	void bigDecimalPowerBeyondDefaultLimitIsRefused() {
		assertThatExceptionOfType(SpelEvaluationException.class)
				.isThrownBy(() -> evaluate("new java.math.BigDecimal('1.5') ^ 400000"))
				.withMessageContaining("exceeding the configured maximum");
	}

	@Test
	void bigIntegerPowerWithinDefaultLimitIsComputed() {
		assertThat(evaluate("T(java.math.BigInteger).valueOf(2) ^ 10")).hasToString("1024");
	}

	private Object evaluate(String expression) {
		return this.parser.parseExpression(expression).getValue(this.context);
	}

}
