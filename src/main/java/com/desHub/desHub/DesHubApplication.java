package com.desHub.desHub;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/*
 * Application entry point.
 *
 * @ConfigurationPropertiesScan enables auto-binding of every record /
 * class annotated with @ConfigurationProperties under this package (in
 * particular MediaStorageProperties), so we do not need a separate
 * @EnableConfigurationProperties declaration per type.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class DesHubApplication {

	// Standard Spring Boot main method: boots the application context and starts the embedded server.
	public static void main(String[] args) {
		SpringApplication.run(DesHubApplication.class, args);
	}

}
