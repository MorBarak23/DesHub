package com.desHub.desHub;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

// The 'test' profile (src/test/resources/application-test.properties) swaps the
// Supabase PostgreSQL datasource for an in-memory H2 database so the context
// loads without network access or real credentials.
@SpringBootTest
@ActiveProfiles("test")
class DesHubApplicationTests {

	@Test
	void contextLoads() {
	}

}
