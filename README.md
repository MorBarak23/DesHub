# DesHub - Secure Portfolio & Networking Platform 🎨🔒

**DesHub** is a comprehensive, high-performance web platform designed for artists and creators to publish and manage their portfolios. Built with a primary focus on **defense-in-depth security**, it ensures that every user, project, and media file is rigorously protected against modern web vulnerabilities.

---

## 🎓 Academic Context

This application was developed as a core project for the **Secure Development course at Afeka College of Engineering**. Its primary goal is to demonstrate the practical, end-to-end implementation of robust web security mechanisms and defensive coding practices within a modern Java environment.

![DesHub Homepage](Screenshots/Home-page.png)

---

## ✨ Core Features

### 🛡️ Smart Authentication & Access

- **Role-Based Ecosystem:** Distinct user roles (`ADMIN`, `ARTIST`, `VISITOR`) with strictly enforced permissions.
- **Google OAuth2 & Native Login:** Seamless "Continue with Google" integration alongside native email registration.
- **Native Email Verification:** Real-time email token verification workflow for new native accounts.
- **Persistent Sessions:** Secure, 30-day `HttpOnly` remember-me cookies for uninterrupted UX.

### 🖼️ Project & Media Management

- **Advanced Project CRUD:** Create, edit, and manage projects with dynamic media galleries.
- **Dynamic Thumbnails:** Auto-assigned cover images with the ability to manually set or update project thumbnails.
- **Hardened Media Lightbox:** Immersive, responsive media viewer anchored directly to the content for optimal UX, featuring keyboard navigation and safe video destruction.
- **Bulk CSV Import:** Upload multiple media URLs instantly via a strict, single-column CSV importer.

### 👤 Customizable Profiles

- **Artist Pages:** Dedicated public profiles showcasing user bios, avatars, and project cards.
- **Secure Avatar Pipeline:** Independent, hardened upload system specifically for user profile pictures.
- **Settings Dashboard:** Manage account details, track total projects, and securely update passwords.

![Artist Profile](Screenshots/Artist-profile.png)

---

## 🔐 Security Architecture & Defenses (The Core)

DesHub does not rely on framework defaults. Every feature is layered under an intentional security model:

- **🛡️ SSRF Defense (6-Layer Guard):** External media URL imports are protected by strict protocol limits, domain allowlists, DNS-rebinding mitigation, local-IP blocking, and streaming size caps.
- **🛑 Mass-Assignment Prevention:** A robust 4-layer defense using narrow DTOs, `@InitBinder` whitelists, `updatable=false` entity constraints, and strict JSON deserialization rules.
- **🔑 IDOR Prevention:** User identity is strictly derived from the server-side `SecurityContextHolder` (never trusting client-side IDs), backed by precise `@PreAuthorize` method security.
- **📁 Hardened File Uploads:** Validates files using **Apache Tika** magic-byte MIME detection (ignoring client headers), assigns UUID-only filenames, and enforces path-traversal kill-switches and strict size caps (50MB).
- **🍪 Secure Sessions (BFF Pattern):** Stateful sessions using `HttpOnly` cookies. No vulnerable JWTs in `localStorage`. Includes session-fixation defense and concurrent login controls.
- **⚔️ CSRF & XSS Mitigation:** Synchronizer Token Pattern (auto-injected by Thymeleaf) and strict server-side rendering to neutralize cross-site scripting attacks.

---

## 🛠️ Tech Stack & Architecture

Built on a modern, scalable backend-for-frontend (BFF) architecture:

- **Language:** Java 21 (Adoptium Temurin)
- **Framework:** Spring Boot 4.0.6 & Spring Security 7
- **Database:** Supabase (Managed PostgreSQL) / Spring Data JPA
- **Frontend:** Thymeleaf (Server-Side Rendering) & Tailwind CSS
- **Security & Hashing:** Argon2id (Bouncy Castle)
- **File Processing:** Apache Tika (MIME detection), Apache Commons CSV

![Admin Panel](Screenshots/Admin-panel.png)

---

## 🚀 Getting Started

### 1. Environment Variables

Configure the following variables in your environment or IDE:

```bash
DB_URL="jdbc:postgresql://db.<ref>.supabase.co:5432/postgres?sslmode=require"
DB_USERNAME="postgres"
DB_PASSWORD="<your-db-password>"
REMEMBER_ME_KEY="<a-long-random-string>"
GOOGLE_CLIENT_ID="<id>.apps.googleusercontent.com" # Optional
GOOGLE_CLIENT_SECRET="<secret>" # Optional
```

### 2. Run The Application

Write the following line in the bash:

```bash
./gradlew.bat bootRun
```

Navigate to http://localhost:8080 in your browser.

### 3. API Documentation

- **Swagger UI:** http://localhost:8080/swagger-ui.html
- **OpenAPI Specs:** http://localhost:8080/v3/api-docs

![DesHub Login Page](Screenshots/Login-page.png)
