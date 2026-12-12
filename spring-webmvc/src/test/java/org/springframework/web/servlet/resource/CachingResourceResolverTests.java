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

import java.util.ArrayList;
import java.util.List;

import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.MockHttpServletRequest;

import static org.junit.Assert.*;

/**
 * Unit tests for
 * {@link org.springframework.web.servlet.resource.CachingResourceResolver}.
 *
 * @author Rossen Stoyanchev
 */
public class CachingResourceResolverTests {

	private Cache cache;

	private ResourceResolverChain chain;

	private List<Resource> locations;


	@Before
	public void setup() {

		this.cache = new ConcurrentMapCache("resourceCache");

		List<ResourceResolver> resolvers = new ArrayList<>();
		resolvers.add(new CachingResourceResolver(this.cache));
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
		this.cache.put(CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + "bar.css", expected);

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
	public void resolveResourceAcceptEncodingInCacheKey() {
		String file = "bar.css";

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		request.addHeader("Accept-Encoding", "gzip");
		Resource expected = this.chain.resolveResource(request, file, this.locations);
		String cacheKey = CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + file + "+encoding=gzip";

		assertEquals(expected, this.cache.get(cacheKey).get());
	}

	@Test
	public void resolveResourceNoAcceptEncodingInCacheKey() {
		String file = "bar.css";

		MockHttpServletRequest request = new MockHttpServletRequest("GET", file);
		Resource expected = this.chain.resolveResource(request, file, this.locations);
		String cacheKey = CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + file;

		assertEquals(expected, this.cache.get(cacheKey).get());
	}

	@Test
	public void resolveResourceMatchingEncoding() {
		Resource resource = Mockito.mock(Resource.class);
		Resource gzResource = Mockito.mock(Resource.class);
		this.cache.put(CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + "bar.css", resource);
		this.cache.put(CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + "bar.css+encoding=gzip", gzResource);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "bar.css");
		assertSame(resource, this.chain.resolveResource(request,"bar.css", this.locations));

		request = new MockHttpServletRequest("GET", "bar.css");
		request.addHeader("Accept-Encoding", "gzip");
		assertSame(gzResource, this.chain.resolveResource(request, "bar.css", this.locations));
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

	private static String resourceKey(String key) {
		return CachingResourceResolver.RESOLVED_RESOURCE_CACHE_KEY_PREFIX + key;
	}

}
