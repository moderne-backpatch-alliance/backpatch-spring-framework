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

package org.springframework.web.socket.adapter;

import java.lang.reflect.Field;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import org.junit.Test;

import org.springframework.util.IdGenerator;
import org.springframework.util.JdkIdGenerator;

import static org.junit.Assert.*;

/**
 * Tests for the session id generator of {@link AbstractWebSocketSession}.
 */
public class WebSocketSessionIdGeneratorTests {

	private static IdGenerator installedGenerator() throws Exception {
		Field field = AbstractWebSocketSession.class.getDeclaredField("idGenerator");
		field.setAccessible(true);
		return (IdGenerator) field.get(null);
	}

	@Test
	public void sessionIdsComeFromASecureRandomBackedGenerator() throws Exception {
		assertTrue(installedGenerator() instanceof JdkIdGenerator);
	}

	@Test
	public void generatedIdsRemainUniqueAndWellFormed() throws Exception {
		IdGenerator generator = installedGenerator();
		Set<UUID> ids = new HashSet<UUID>();
		for (int i = 0; i < 1000; i++) {
			UUID id = generator.generateId();
			assertNotNull(id);
			assertTrue("duplicate id at iteration " + i, ids.add(id));
		}
	}

}
