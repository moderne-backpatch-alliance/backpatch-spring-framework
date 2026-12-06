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

package org.springframework.remoting.httpinvoker;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

import org.junit.Before;
import org.junit.Test;

import org.springframework.mock.web.test.MockHttpServletRequest;
import org.springframework.mock.web.test.MockHttpServletResponse;
import org.springframework.remoting.support.RemoteInvocation;
import org.springframework.remoting.support.RemoteInvocationResult;
import org.springframework.tests.sample.beans.ITestBean;
import org.springframework.tests.sample.beans.TestBean;

import static org.junit.Assert.*;

/**
 * Regression tests for CVE-2016-1000027: the HTTP invoker server path must not run Java
 * deserialization on a remote caller's bytes. {@link DeserializationProbe} records whether
 * {@code readObject()} ran at all, so these tests carry no gadget chain.
 *
 * @author Moderne Backpatch Alliance
 */
public class HttpInvokerDeserializationGuardTests {

	@Before
	public void resetProbe() {
		DeserializationProbe.deserialized = false;
	}

	@Test
	public void serviceExporterRefusesToDeserializeRequestBody() throws Exception {
		HttpInvokerServiceExporter exporter = new HttpInvokerServiceExporter();
		exporter.setServiceInterface(ITestBean.class);
		exporter.setService(new TestBean("myname", 99));
		exporter.afterPropertiesSet();

		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setContent(serialize(new DeserializationProbe()));
		MockHttpServletResponse response = new MockHttpServletResponse();

		try {
			exporter.handleRequest(request, response);
			fail("Should have refused to deserialize the request body");
		}
		catch (IOException ex) {
			assertTrue(ex.getMessage(), ex.getMessage().contains("CVE-2016-1000027"));
		}
		assertFalse("readObject() must not run on a request body supplied by a remote caller",
				DeserializationProbe.deserialized);
	}

	// The guard must be declared in spring-web, not inherited from spring-context: a consumer
	// who replaces spring-web alone keeps its own spring-context. Reflection keeps this
	// compiling at the baseline, so the fail-before run fails rather than not building.
	@Test
	public void serviceExporterDeclaresItsOwnGuard() throws Exception {
		assertGuardIsDeclaredBy(HttpInvokerServiceExporter.class, new HttpInvokerServiceExporter());
	}

	@Test
	public void simpleServiceExporterDeclaresItsOwnGuard() throws Exception {
		assertGuardIsDeclaredBy(SimpleHttpInvokerServiceExporter.class, new SimpleHttpInvokerServiceExporter());
	}

	@Test
	public void clientRequestExecutorReadsTheResultOfATrustedServer() throws Exception {
		byte[] responseBody = serialize(new RemoteInvocationResult("pong"));

		assertEquals("pong", new StubExecutor().readResult(new ByteArrayInputStream(responseBody)).getValue());
	}

	@Test
	public void writingInvocationsIsUnaffected() throws Exception {
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		new StubExecutor().writeInvocation(new RemoteInvocation("getName", new Class<?>[0], new Object[0]), baos);

		assertTrue("only the server read direction is disabled; serialization still works", baos.size() > 0);
	}

	private void assertGuardIsDeclaredBy(Class<?> exporterType, Object exporter) throws Exception {
		Method guard = null;
		try {
			guard = exporterType.getDeclaredMethod("createObjectInputStream", InputStream.class);
		}
		catch (NoSuchMethodException ex) {
			fail(exporterType.getSimpleName() + " must declare createObjectInputStream itself");
		}
		guard.setAccessible(true);
		try {
			guard.invoke(exporter, new ByteArrayInputStream(serialize(new DeserializationProbe())));
			fail("Should have refused to deserialize the request body");
		}
		catch (InvocationTargetException ex) {
			assertTrue(ex.getCause() instanceof IOException);
			assertTrue(ex.getCause().getMessage(), ex.getCause().getMessage().contains("CVE-2016-1000027"));
		}
		assertFalse("readObject() must not run on a request body supplied by a remote caller",
				DeserializationProbe.deserialized);
	}

	private static byte[] serialize(Object obj) throws IOException {
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		ObjectOutputStream oos = new ObjectOutputStream(baos);
		try {
			oos.writeObject(obj);
		}
		finally {
			oos.close();
		}
		return baos.toByteArray();
	}


	@SuppressWarnings("serial")
	static class DeserializationProbe implements Serializable {

		static boolean deserialized;

		private void readObject(ObjectInputStream ois) throws IOException, ClassNotFoundException {
			ois.defaultReadObject();
			deserialized = true;
		}
	}


	private static class StubExecutor extends AbstractHttpInvokerRequestExecutor {

		@Override
		protected RemoteInvocationResult doExecuteRequest(
				HttpInvokerClientConfiguration config, ByteArrayOutputStream baos) {
			throw new UnsupportedOperationException("not used by these tests");
		}

		void writeInvocation(RemoteInvocation invocation, ByteArrayOutputStream baos) throws IOException {
			writeRemoteInvocation(invocation, baos);
		}

		RemoteInvocationResult readResult(InputStream is) throws IOException, ClassNotFoundException {
			return readRemoteInvocationResult(is, null);
		}
	}

}
