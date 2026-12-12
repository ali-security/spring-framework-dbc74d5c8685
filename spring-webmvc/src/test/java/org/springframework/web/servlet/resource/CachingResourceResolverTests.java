/*
 * Copyright 2002-2015 the original author or authors.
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
import java.util.Collections;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.MockHttpServletRequest;
import org.springframework.util.FileCopyUtils;

import static org.junit.Assert.*;

/**
 * Unit tests for
 * {@link org.springframework.web.servlet.resource.CachingResourceResolver}.
 *
 * @author Rossen Stoyanchev
 */
public class CachingResourceResolverTests {

	private Cache cache;

	private CachingResourceResolver cachingResolver;

	private ResourceResolverChain chain;

	private List<Resource> locations;


	@Before
	public void setup() {

		this.cache = new ConcurrentMapCache("resourceCache");

		List<ResourceResolver> resolvers = new ArrayList<>();
		this.cachingResolver = new CachingResourceResolver(this.cache);
		resolvers.add(this.cachingResolver);
		resolvers.add(new GzipResourceResolver());
		resolvers.add(new PathResourceResolver());
		this.chain = new DefaultResourceResolverChain(resolvers);

		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
	}


	@Test
	public void resolveResourceInternal() {
		String file = "bar.css";
		Resource expected = new ClassPathResource("test/" + file, getClass());
		Resource actual = this.chain.resolveResource(null, file, this.locations);

		assertEquals(expected, actual);
	}

	@Test
	public void resolveResourceInternalFromCache() {

		Resource expected = Mockito.mock(Resource.class);
		this.cache.put(this.cachingResolver.computeKey(null, "bar.css", this.locations), expected);

		String file = "bar.css";
		Resource actual = this.chain.resolveResource(null, file, this.locations);

		assertSame(expected, actual);
	}

	@Test
	public void resolveResourceInternalNoMatch() {
		assertNull(this.chain.resolveResource(null, "invalid.css", this.locations));
	}

	@Test
	public void resolverUrlPath() {
		String expected = "/foo.css";
		String actual = this.chain.resolveUrlPath(expected, this.locations);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathFromCache() {
		String expected = "cached-imaginary.css";
		this.cache.put(CachingResourceResolver.RESOLVED_URL_PATH_CACHE_KEY_PREFIX + "imaginary.css", expected);
		String actual = this.chain.resolveUrlPath("imaginary.css", this.locations);

		assertEquals(expected, actual);
	}

	@Test
	public void resolverUrlPathNoMatch() {
		assertNull(this.chain.resolveUrlPath("invalid.css", this.locations));
	}

	@Test
	public void resolveResourceAcceptEncodingInCacheKey() throws IOException {
		String file = "bar.css";
		Path gzFilePath = createGzFile(file);

		try {
			// 1. Resolve plain resource

			MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
			this.chain.resolveResource(request, file, this.locations);

			Resource actual = getFromResourceCache(request, file);
			assertEquals("bar.css", actual.getFile().getName());

			// 2. Resolve with Accept-Encoding

			request = new MockHttpServletRequest("GET", file);
			request.addHeader("Accept-Encoding", "gzip ; a=b  , deflate ,  br  ; c=d ");
			this.chain.resolveResource(request, file, this.locations);

			actual = getFromResourceCache(request, file);
			assertEquals("bar.css.gz", actual.getFile().getName());

			// 3. Resolve with Accept-Encoding but no matching codings

			request = new MockHttpServletRequest("GET", file);
			request.addHeader("Accept-Encoding", "deflate");
			this.chain.resolveResource(request, file, this.locations);

			actual = getFromResourceCache(request, file);
			assertEquals("bar.css", actual.getFile().getName());
		}
		finally {
			Files.deleteIfExists(gzFilePath);
		}
	}

	@Test
	public void resolveResourceNoAcceptEncodingInCacheKey() throws IOException {
		String file = "bar.css";

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		this.chain.resolveResource(request, file, this.locations);

		Resource actual = getFromResourceCache(request, file);
		assertEquals("bar.css", actual.getFile().getName());
	}

	@Test
	public void resolveResourceMatchingEncoding() {
		Resource resource = Mockito.mock(Resource.class);
		Resource gzResource = Mockito.mock(Resource.class);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");
		this.cache.put(this.cachingResolver.computeKey(request, "bar.css", this.locations), resource);

		MockHttpServletRequest gzipRequest = new MockHttpServletRequest("GET", "bar.css");
		gzipRequest.addHeader("Accept-Encoding", "gzip");
		this.cache.put(this.cachingResolver.computeKey(gzipRequest, "bar.css", this.locations), gzResource);

		assertSame(resource, this.chain.resolveResource(request, "bar.css", this.locations));
		assertSame(gzResource, this.chain.resolveResource(gzipRequest, "bar.css", this.locations));
	}

	@Test  // CVE-2026-41841
	public void shareCacheBetweenResourceLocations() {
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");

		List<Resource> firstLocations = Collections.singletonList(new ClassPathResource("testalternatepath/", getClass()));
		Resource firstResource = this.chain.resolveResource(request, "bar.css", firstLocations);

		List<Resource> secondLocations = Collections.singletonList(new ClassPathResource("test/", getClass()));
		Resource secondResource = this.chain.resolveResource(request, "bar.css", secondLocations);

		assertNotSame(firstResource, secondResource);
		assertEquals(new ClassPathResource("testalternatepath/bar.css", getClass()), firstResource);
		assertEquals(new ClassPathResource("test/bar.css", getClass()), secondResource);
	}

	@Test  // CVE-2026-41841
	public void resolveResourceCachedForOtherLocationsIsNotServed() {
		// "baz.css" only exists in "testalternatepath/", not in "test/"
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "baz.css");

		List<Resource> otherLocations = Collections.singletonList(new ClassPathResource("testalternatepath/", getClass()));
		Resource otherResource = this.chain.resolveResource(request, "baz.css", otherLocations);
		assertNotNull(otherResource);

		assertNull(this.chain.resolveResource(request, "baz.css", this.locations));
		assertNull(this.chain.resolveResource(null, "baz.css", this.locations));
	}

	@Test  // CVE-2026-22741
	public void resolveResourceAcceptEncodingCacheKeyIsCaseInsensitive() {
		String file = "bar.css";

		for (String acceptEncoding : new String[] {"GZIP", "Gzip", "deflate, GZIP;q=1.0", " br , gzip "}) {
			this.cache.clear();
			MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
			request.addHeader("Accept-Encoding", acceptEncoding);
			Resource expected = this.chain.resolveResource(request, file, this.locations);

			Cache.ValueWrapper gzipEntry = this.cache.get(resourceKey(file + "+encoding=gzip"));
			assertNotNull("Expected gzip cache key for Accept-Encoding [" + acceptEncoding + "]", gzipEntry);
			assertEquals(expected, gzipEntry.get());
			assertNull(this.cache.get(resourceKey(file)));
		}
	}

	@Test  // CVE-2026-22741
	public void resolveResourceSubstringEncodingNotInCacheKey() {
		String file = "bar.css";

		for (String acceptEncoding : new String[] {"xgzip", "gzipx", "x-gzip-foo", "identity, notgzip;q=1", "   "}) {
			this.cache.clear();
			MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
			request.addHeader("Accept-Encoding", acceptEncoding);
			Resource expected = this.chain.resolveResource(request, file, this.locations);

			Cache.ValueWrapper plainEntry = this.cache.get(resourceKey(file));
			assertNotNull("Expected plain cache key for Accept-Encoding [" + acceptEncoding + "]", plainEntry);
			assertEquals(expected, plainEntry.get());
			assertNull(this.cache.get(resourceKey(file + "+encoding=gzip")));
		}
	}

	@Test  // CVE-2026-22741
	public void cacheKeyMatchesGzipResolution() {
		CachingResourceResolver cachingResolver = new CachingResourceResolver(this.cache);

		for (String acceptEncoding : new String[] {"gzip", "GZIP", "deflate, gzip;q=1.0", "xgzip", "gzipx", "   "}) {
			MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");
			request.addHeader("Accept-Encoding", acceptEncoding);
			boolean gzipAccepted = GzipResourceResolver.parseAcceptEncoding(request).contains("gzip");
			String cacheKey = cachingResolver.computeKey(request, "bar.css");

			assertEquals("Cache key [" + cacheKey + "] disagrees with gzip resolution for Accept-Encoding [" +
					acceptEncoding + "]", gzipAccepted, cacheKey.endsWith("+encoding=gzip"));
		}
	}

	private Resource getFromResourceCache(MockHttpServletRequest request, String file) {
		String cacheKey = this.cachingResolver.computeKey(request, file, this.locations);
		return this.cache.get(cacheKey, Resource.class);
	}

	private String resourceKey(String key) {
		return CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX +
				Integer.toHexString(this.locations.hashCode()) + ":" + key;
	}

	private static Path createGzFile(String filePath) throws IOException {
		Resource location = new ClassPathResource("test/", CachingResourceResolverTests.class);
		Resource fileResource = new FileSystemResource(location.createRelative(filePath).getFile());
		Path gzFilePath = Paths.get(fileResource.getFile().getAbsolutePath() + ".gz");
		Files.deleteIfExists(gzFilePath);
		File gzFile = Files.createFile(gzFilePath).toFile();
		GZIPOutputStream out = new GZIPOutputStream(new FileOutputStream(gzFile));
		FileCopyUtils.copy(fileResource.getInputStream(), out);
		gzFile.deleteOnExit();
		return gzFilePath;
	}

}
