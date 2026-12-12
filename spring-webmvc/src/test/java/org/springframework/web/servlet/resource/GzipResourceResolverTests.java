/*
 * Copyright 2002-2016 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.servlet.resource;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.MockHttpServletRequest;
import org.springframework.util.FileCopyUtils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;


/**
 * Unit tests for {@link GzipResourceResolver}.
 *
 * @author Jeremy Grelle
 * @author Rossen Stoyanchev
 */
public class GzipResourceResolverTests {

	private ResourceResolverChain resolver;

	private List<Resource> locations;

	private Cache cache;


	@BeforeClass
	public static void createGzippedResources() throws IOException {
		createGzFile("/js/foo.js");
		createGzFile("foo-e36d2e05253c6c7085a91522ce43a0b4.css");
	}

	private static void createGzFile(String filePath) throws IOException {
		Resource location = new ClassPathResource("test/", GzipResourceResolverTests.class);
		Resource fileResource = new FileSystemResource(location.createRelative(filePath).getFile());
		Path gzFilePath = Paths.get(fileResource.getFile().getAbsolutePath() + ".gz");
		Files.deleteIfExists(gzFilePath);
		File gzFile = Files.createFile(gzFilePath).toFile();
		GZIPOutputStream out = new GZIPOutputStream(new FileOutputStream(gzFile));
		FileCopyUtils.copy(fileResource.getInputStream(), out);
		gzFile.deleteOnExit();
	}


	@Before
	public void setUp() {
		this.cache = new ConcurrentMapCache("resourceCache");

		Map<String, VersionStrategy> versionStrategyMap = new HashMap<>();
		versionStrategyMap.put("/**", new ContentVersionStrategy());
		VersionResourceResolver versionResolver = new VersionResourceResolver();
		versionResolver.setStrategyMap(versionStrategyMap);

		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new CachingResourceResolver(this.cache));
		resolvers.add(new GzipResourceResolver());
		resolvers.add(versionResolver);
		resolvers.add(new PathResourceResolver());
		this.resolver = new DefaultResourceResolverChain(resolvers);

		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
		this.locations.add(new ClassPathResource("testalternatepath/", getClass()));
	}


	@Test
	public void resolveGzippedFile() throws IOException {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.addHeader("Accept-Encoding", "gzip");
		String file = "js/foo.js";
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		String gzFile = file + ".gz";
		Resource resource = new ClassPathResource("test/"+gzFile, getClass());
		assertEquals(resource.getDescription(), resolved.getDescription());
		assertEquals(new ClassPathResource("test/" + file).getFilename(), resolved.getFilename());
		assertTrue("Expected " + resolved + " to be of type " + HttpResource.class,
				resolved instanceof HttpResource);
	}

	@Test
	public void resolveFingerprintedGzippedFile() throws IOException {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.addHeader("Accept-Encoding", "gzip");
		String file = "foo-e36d2e05253c6c7085a91522ce43a0b4.css";
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		String gzFile = file + ".gz";
		Resource resource = new ClassPathResource("test/"+gzFile, getClass());
		assertEquals(resource.getDescription(), resolved.getDescription());
		assertEquals(new ClassPathResource("test/"+file).getFilename(), resolved.getFilename());
		assertTrue("Expected " + resolved + " to be of type " + HttpResource.class,
				resolved instanceof HttpResource);
	}

	@Test
	public void resolveFromCacheWithEncodingVariants() throws IOException {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "gzip");
		String file = "js/foo.js";
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		String gzFile = file + ".gz";
		Resource gzResource = new ClassPathResource("test/"+gzFile, getClass());
		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertEquals(new ClassPathResource("test/" + file).getFilename(), resolved.getFilename());
		assertTrue("Expected " + resolved + " to be of type " + HttpResource.class,
				resolved instanceof HttpResource);

		// resolved resource is now cached in CachingResourceResolver

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		Resource resource = new ClassPathResource("test/"+file, getClass());
		assertEquals(resource.getDescription(), resolved.getDescription());
		assertEquals(new ClassPathResource("test/" + file).getFilename(), resolved.getFilename());
		assertFalse("Expected " + resolved + " to *not* be of type " + HttpResource.class,
				resolved instanceof HttpResource);
	}

	@Test // SPR-13149
	public void resolveWithNullRequest() throws IOException {
		String file = "js/foo.js";
		Resource resolved = this.resolver.resolveResource(null, file, this.locations);

		String gzFile = file+".gz";
		Resource gzResource = new ClassPathResource("test/"+gzFile, getClass());
		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertEquals(new ClassPathResource("test/" + file).getFilename(), resolved.getFilename());
		assertTrue("Expected " + resolved + " to be of type " + HttpResource.class,
				resolved instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void resolveGzippedFileWithCaseInsensitiveAcceptEncoding() throws IOException {
		String file = "js/foo.js";
		Resource gzResource = new ClassPathResource("test/" + file + ".gz", getClass());

		for (String acceptEncoding : new String[] {"GZIP", "Gzip", "deflate, GZip;q=1.0"}) {
			MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
			request.addHeader("Accept-Encoding", acceptEncoding);
			Resource resolved = this.resolver.resolveResource(request, file, this.locations);

			assertEquals(acceptEncoding, gzResource.getDescription(), resolved.getDescription());
			assertTrue("Expected " + resolved + " to be of type " + HttpResource.class +
					" for Accept-Encoding [" + acceptEncoding + "]", resolved instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void resolveGzippedFileWithMultipleAcceptedEncodings() throws IOException {
		String file = "js/foo.js";
		Resource gzResource = new ClassPathResource("test/" + file + ".gz", getClass());

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "deflate, gzip;q=0.9, *;q=0.1");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertTrue("Expected " + resolved + " to be of type " + HttpResource.class,
				resolved instanceof HttpResource);
		assertEquals("gzip", ((HttpResource) resolved).getResponseHeaders().getFirst("Content-Encoding"));
	}

	@Test  // CVE-2026-22741
	public void doNotResolveGzippedFileWhenAcceptEncodingOnlyContainsGzipSubstring() throws IOException {
		String file = "js/foo.js";
		Resource resource = new ClassPathResource("test/" + file, getClass());

		for (String acceptEncoding : new String[] {"xgzip", "gzipped", "x-gzip-foo", "identity;q=1, notgzip", "   ", ",,"}) {
			MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
			request.addHeader("Accept-Encoding", acceptEncoding);
			Resource resolved = this.resolver.resolveResource(request, file, this.locations);

			assertEquals(acceptEncoding, resource.getDescription(), resolved.getDescription());
			assertFalse("Expected " + resolved + " to *not* be of type " + HttpResource.class +
					" for Accept-Encoding [" + acceptEncoding + "]", resolved instanceof HttpResource);
		}
	}

	@Test  // CVE-2026-22741
	public void cacheNotPoisonedByUpperCaseAcceptEncoding() throws IOException {
		String file = "js/foo.js";
		Resource resource = new ClassPathResource("test/" + file, getClass());
		Resource gzResource = new ClassPathResource("test/" + file + ".gz", getClass());

		// 1. An upper case coding resolves (and caches) the gzipped variant
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "GZIP");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertTrue(resolved instanceof HttpResource);

		// 2. A client that does not accept gzip must not be served the cached gzipped variant
		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(resource.getDescription(), resolved.getDescription());
		assertFalse("Expected " + resolved + " to *not* be of type " + HttpResource.class,
				resolved instanceof HttpResource);

		// 3. A client that accepts gzip gets the gzipped variant
		request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "gzip");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertTrue(resolved instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void cacheNotPoisonedByGzipSubstringAcceptEncoding() throws IOException {
		String file = "js/foo.js";
		Resource resource = new ClassPathResource("test/" + file, getClass());
		Resource gzResource = new ClassPathResource("test/" + file + ".gz", getClass());

		// 1. A coding that merely contains "gzip" resolves (and caches) the plain variant
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "x-gzip-foo");
		Resource resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(resource.getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);

		// 2. A client that accepts gzip still gets the gzipped variant
		request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "gzip, deflate");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(gzResource.getDescription(), resolved.getDescription());
		assertTrue(resolved instanceof HttpResource);

		// 3. A client that sends no Accept-Encoding gets the plain variant
		request = new MockHttpServletRequest("GET", "/js/foo.js");
		resolved = this.resolver.resolveResource(request, file, this.locations);

		assertEquals(resource.getDescription(), resolved.getDescription());
		assertFalse(resolved instanceof HttpResource);
	}

	@Test  // CVE-2026-22741
	public void parseAcceptEncoding() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/foo.js");
		assertTrue(GzipResourceResolver.parseAcceptEncoding(request).isEmpty());

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "   ");
		assertTrue(GzipResourceResolver.parseAcceptEncoding(request).isEmpty());

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", " GZIP ; q=1.0 , deflate,  Br;q=0.5 ,, ");
		assertEquals(Arrays.asList("gzip", "deflate", "br"), GzipResourceResolver.parseAcceptEncoding(request));

		request = new MockHttpServletRequest("GET", "/js/foo.js");
		request.addHeader("Accept-Encoding", "x-gzip-foo, hybrid, notgzip;q=1");
		assertEquals(Arrays.asList("x-gzip-foo", "hybrid", "notgzip"),
				GzipResourceResolver.parseAcceptEncoding(request));
	}

}
