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
package org.springframework.expression.spel.standard;

import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import org.springframework.core.Ordered;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.SpelCompilerMode;
import org.springframework.expression.spel.SpelParserConfiguration;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * SpEL compilation in a {@link SimpleEvaluationContext} that does not opt into it.
 */
class SimpleEvaluationContextCompilationTests {

	private final SpelExpressionParser parser =
			new SpelExpressionParser(new SpelParserConfiguration(SpelCompilerMode.IMMEDIATE, null));


	@Test
	void simpleEvaluationContextDoesNotCompile() throws Exception {
		Expression expression = this.parser.parseExpression("order");
		SimpleEvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();

		IntStream.rangeClosed(1, 5).forEach(i -> assertThat(expression.getValue(context, new OrderedComponent())).isEqualTo(42));
		assertThat(field(expression, "compiledAst")).isNull();
	}

	@Test
	void simpleEvaluationContextDoesNotRunExpressionCompiledElsewhere() throws Exception {
		Expression expression = this.parser.parseExpression("order");
		StandardEvaluationContext standardContext = new StandardEvaluationContext();
		IntStream.rangeClosed(1, 2).forEach(i -> assertThat(expression.getValue(standardContext, new OrderedComponent())).isEqualTo(42));
		assertThat(field(expression, "compiledAst")).isNotNull();

		int interpreted = ((AtomicInteger) field(expression, "interpretedCount")).get();
		assertThat(expression.getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build(), new OrderedComponent())).isEqualTo(42);
		assertThat(((AtomicInteger) field(expression, "interpretedCount")).get()).isEqualTo(interpreted + 1);
	}

	private static Object field(Expression expression, String name) throws Exception {
		Field field = SpelExpression.class.getDeclaredField(name);
		field.setAccessible(true);
		return field.get(expression);
	}


	public static class OrderedComponent implements Ordered {

		@Override
		public int getOrder() {
			return 42;
		}
	}

}
