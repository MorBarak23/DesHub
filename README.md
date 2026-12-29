# DesHub - Secure Portfolio Platform for Artists

DesHub is a web platform where artists publish and manage their portfolios. It is a server-rendered Spring Boot application, and security was treated as a design requirement in every feature.

Built for the **Secure Development** course at **Afeka College of Engineering**.

![DesHub Homepage](Screenshots/Home-page.png)

---

## Features

### Accounts and Access

- **Roles:** `ADMIN`, `ARTIST` and `VISITOR`. New users choose between artist and visitor.
- **Two ways to sign in:** Username and password, or Google (OAuth2 / OpenID Connect).
- **Email verification:** New accounts must be verified through a single link that expires after 24 hours. In this development version the link is written to the server log and no email is sent.
- **Remember me:** Optional 30-day login using an `HttpOnly` cookie.

### Projects and Media

- **Projects:** Create, edit and delete projects, each with a gallery of up to 20 images and videos.
- **Three ways to add media:** File upload, import from a URL, or bulk import from a CSV file of URLs.
- **Cover images:** Assigned automatically, and can be changed by the owner.
- **Media viewer:** Full gallery view with keyboard navigation.

### Profiles

- **Public artist pages:** Bio, avatar and project cards.
- **Settings:** Update the avatar and password, and view account details.

![Artist Profile](Screenshots/Artist-profile.png)

---

## Security

DesHub builds on Spring Security and adds its own checks where the framework does not cover the risk.

| Risk | How it is handled |
| --- | --- |
| **SSRF** (media import from URL) | HTTPS only, a domain allowlist, blocking of private and local IP addresses, no redirects, timeouts and a size limit |
| **IDOR** | The user's identity comes from the server-side session, and `@PreAuthorize` checks project ownership before every change |
| **Mass assignment** | Narrow DTOs, `@InitBinder` field allowlists and `updatable = false` on sensitive columns |
| **Malicious uploads** | File type detected from content with Apache Tika, random UUID filenames, path traversal checks and a 50 MB limit |
| **CSRF** | A cookie-based CSRF token (`CookieCsrfTokenRepository`), required on every state-changing request |
| **XSS** | Thymeleaf escapes user content by default, and unescaped output is not used |
| **Password storage** | Argon2id hashing |
| **Session attacks** | Server-side sessions, with a new session ID issued at login |
| **Token theft** | Only a SHA-256 hash of each email verification token is stored |

**Known limitation:** DNS rebinding protection is best effort. Addresses are checked before the request, but the connection is not pinned to the checked address. The domain allowlist is the main defense.

![Admin Panel](Screenshots/Admin-panel.png)

---

## Tech Stack

- **Language:** Java 21
- **Framework:** Spring Boot 4, Spring MVC, Spring Security 7
- **Database:** PostgreSQL (hosted on Supabase), Spring Data JPA
- **Frontend:** Thymeleaf, Tailwind CSS
- **Libraries:** Apache Tika, Apache Commons CSV, Bouncy Castle
- **Testing:** JUnit, Spring Boot Test, H2

---

## Getting Started

**Requirements:** Java 21 and a PostgreSQL database.

### 1. Set the environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `DB_URL` | Yes | `jdbc:postgresql://<host>:5432/postgres?sslmode=require` |
| `DB_USERNAME` | Yes | Database user |
| `DB_PASSWORD` | Yes | Database password |
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth client ID. Any placeholder value works if you do not need Google sign-in |
| `GOOGLE_CLIENT_SECRET` | Yes | Google OAuth client secret. A placeholder works here too |
| `REMEMBER_ME_KEY` | In production | A long random string that signs the remember-me cookie |

### 2. Set the storage folders

Uploaded files are saved outside the project. Change these two paths in `src/main/resources/application.properties` to folders on your machine:

```properties
deshub.media.storage-path=C:/path/to/uploads/media
deshub.avatar.storage-path=C:/path/to/uploads/avatars
```

### 3. Run the application

Windows:

```powershell
.\gradlew.bat bootRun
```

macOS or Linux:

```bash
./gradlew bootRun
```

Open http://localhost:8080. The first account registered becomes the administrator.

API documentation is available at http://localhost:8080/swagger-ui.html.

![DesHub Login Page](Screenshots/Login-page.png)

---

## Tests

The project has 19 automated tests covering login, authorization, CSRF, project creation, and profile and password changes. They run on an in-memory H2 database, so PostgreSQL is not needed. The two Google variables must be set, and placeholder values are enough.

```bash
./gradlew test
```

---

## Author

**Mor Barak**, Computer Science student at Afeka College of Engineering

[Website](https://morbarak23.github.io) | [GitHub](https://github.com/MorBarak23)
