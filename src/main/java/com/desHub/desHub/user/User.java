package com.desHub.desHub.user;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import org.hibernate.annotations.ColumnDefault;

import java.time.Instant;
import java.util.UUID;

/*
 * JPA entity representing an application user.
 * The entity stores only the Argon2 password hash, never the raw password,
 * and uses a UUID primary key to avoid sequential-ID enumeration attacks.
 *
 * Two authentication providers are supported (see AuthProvider):
 *   - LOCAL  users have a non-null passwordHash and must have emailVerified=true
 *            to log in (see CustomUserDetailsService).
 *   - GOOGLE users have a null passwordHash (they authenticate via Google OAuth2)
 *            and are always provisioned with emailVerified=true because Google
 *            has already proven ownership of the mailbox.
 */
@Entity
@Table(
        name = "users",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_users_username", columnNames = "username"),
                @UniqueConstraint(name = "uk_users_email", columnNames = "email")
        }
)
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "username", nullable = false, length = 50)
    private String username;

    @Column(name = "email", nullable = false, length = 254)
    private String email;

    // Holds the Argon2id hash produced by Argon2PasswordEncoder; the raw password is never persisted.
    // Nullable because federated (OAuth2 / GOOGLE) users have no local password — the credential store
    // is Google itself. UserService.changePassword refuses when this column is null.
    @Column(name = "password_hash", length = 255)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false, length = 20)
    private Role role;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    // Free-form biography shown on the artist's profile page; nullable until the user chooses to write one.
    @Column(name = "bio", length = 1000)
    private String bio;

    // Server-generated UUID.ext filename of the user's current avatar on disk; null until an upload lands.
    // AvatarStorageService is the sole authority on how this value is created (Tika-verified image with
    // safe extension) and where the file lives on disk (deshub.avatar.storage-path). Templates append
    // this value as a cache-buster (?v=...) on the /avatar/{id} URL so the browser refetches after an
    // avatar change.
    @Column(name = "avatar_stored_filename", length = 100)
    private String avatarStoredFilename;

    // Tika-detected MIME type of the current avatar; served back on the /avatar/{id} response so the
    // Content-Type header is trustworthy (never derived from the user's original filename).
    @Column(name = "avatar_content_type", length = 100)
    private String avatarContentType;

    /*
     * True once the user has proven ownership of their email address:
     *   - LOCAL  users: false at row creation; flipped true when the verification-link
     *                   token from EmailVerificationService is redeemed at /verify-email.
     *   - GOOGLE users: always true at row creation (Google already verified the mailbox).
     *
     * CustomUserDetailsService reads this to compute the UserDetails.isEnabled() flag,
     * so an unverified LOCAL account is refused at authentication time with a
     * DisabledException that our failure handler translates to /login?unverified.
     *
     * @ColumnDefault("true") is critical for ddl-auto=update on a database that
     * already has user rows from prior sprints: PostgreSQL refuses to add a NOT NULL
     * column to a populated table unless the ALTER TABLE carries a DEFAULT clause,
     * which Hibernate emits from this annotation. Pre-existing accounts (all local,
     * all created before verification existed) are backfilled to TRUE so their
     * owners are not locked out on the very next login. New rows still get the
     * value from the Java field default (false for LOCAL registrations) because
     * Hibernate always sends the field's value in the INSERT — the DB default is
     * only applied when the column is absent from the INSERT column list, which
     * never happens for a JPA-mapped field.
     */
    @Column(name = "email_verified", nullable = false)
    @ColumnDefault("true")
    private boolean emailVerified = false;

    /*
     * Which credential store authenticates this user (see AuthProvider).
     * Written once at row creation and never mutated afterward — there is
     * intentionally NO setter, mirroring the immutability of username / email /
     * role. UserService.changePassword uses this (indirectly, via passwordHash
     * nullness) to refuse cleanly for OAuth2 accounts.
     *
     * @ColumnDefault("'LOCAL'") lets ddl-auto=update add the NOT NULL column on a
     * populated PostgreSQL table (same rationale as email_verified above): every
     * pre-existing row was created before OAuth2 support arrived, so LOCAL is the
     * only correct value to backfill. Single quotes wrap the string literal
     * because @ColumnDefault emits the value verbatim into the SQL DEFAULT clause;
     * without them Postgres would look for an unquoted identifier called LOCAL.
     */
    @Enumerated(EnumType.STRING)
    @Column(name = "auth_provider", nullable = false, length = 20)
    @ColumnDefault("'LOCAL'")
    private AuthProvider authProvider = AuthProvider.LOCAL;

    // JPA-required protected no-args constructor; not intended for application code.
    protected User() {
    }

    /*
     * Legacy 4-arg constructor kept for backward-compatible callers and for test
     * fixtures that pre-seed a ready-to-log-in user. Sets authProvider=LOCAL and
     * emailVerified=true — the "the caller has already done the verification
     * work" interpretation. Production registration MUST use the 6-arg
     * constructor via AuthService.register, which sets emailVerified=false and
     * routes activation through EmailVerificationService.
     */
    public User(String username, String email, String passwordHash, Role role) {
        this.username = username;
        this.email = email;
        this.passwordHash = passwordHash;
        this.role = role;
        this.authProvider = AuthProvider.LOCAL;
        this.emailVerified = true;
    }

    /*
     * Creates a new user with an explicit auth provider and verification status.
     * The provider argument fixes the credential store for the account's lifetime;
     * passwordHash may be null (federated providers do not store a local password).
     */
    public User(String username, String email, String passwordHash, Role role,
                AuthProvider authProvider, boolean emailVerified) {
        this.username = username;
        this.email = email;
        this.passwordHash = passwordHash;
        this.role = role;
        this.authProvider = authProvider;
        this.emailVerified = emailVerified;
    }

    // Sets the creation timestamp automatically just before the entity is first persisted.
    @PrePersist
    void onCreate() {
        this.createdAt = Instant.now();
    }

    // Returns the user's UUID primary key.
    public UUID getId() {
        return id;
    }

    // Returns the user's unique username used for login.
    public String getUsername() {
        return username;
    }

    // Returns the user's unique email address.
    public String getEmail() {
        return email;
    }

    // Returns the stored Argon2 password hash used during authentication verification (null for OAuth2 accounts).
    public String getPasswordHash() {
        return passwordHash;
    }

    // Returns the authorization role granted to this user.
    public Role getRole() {
        return role;
    }

    // Returns the moment the account was created, populated by the PrePersist callback.
    public Instant getCreatedAt() {
        return createdAt;
    }

    // Returns the user's biography text, or null if they have not written one.
    public String getBio() {
        return bio;
    }

    // Updates the user's biography; called by UserService.updateBio.
    public void setBio(String bio) {
        this.bio = bio;
    }

    // Returns the server-generated UUID.ext filename of the user's current avatar, or null when none set.
    public String getAvatarStoredFilename() {
        return avatarStoredFilename;
    }

    // Updates the current avatar filename; AvatarService is the sole authorized caller.
    public void setAvatarStoredFilename(String avatarStoredFilename) {
        this.avatarStoredFilename = avatarStoredFilename;
    }

    // Returns the Tika-detected MIME type of the current avatar, or null when none set.
    public String getAvatarContentType() {
        return avatarContentType;
    }

    // Updates the current avatar MIME type; AvatarService is the sole authorized caller.
    public void setAvatarContentType(String avatarContentType) {
        this.avatarContentType = avatarContentType;
    }

    // Returns whether the user has proven ownership of their email address (see field javadoc).
    public boolean isEmailVerified() {
        return emailVerified;
    }

    // Returns which credential store authenticates this user; immutable after row creation.
    public AuthProvider getAuthProvider() {
        return authProvider;
    }

    /*
     * Marks the user's email address as verified.
     * The ONLY authorized caller is EmailVerificationService.verify(...), which
     * runs AFTER it has confirmed the presented token matches the hashed value
     * stored in email_verification_tokens and has not expired. Named
     * markEmailVerified rather than setEmailVerified to signal this is a
     * deliberate, one-way state change (there is no unverify path).
     */
    public void markEmailVerified() {
        this.emailVerified = true;
    }

    /*
     * Replaces the stored password hash with a freshly computed one.
     * Named updatePasswordHash rather than setPasswordHash to signal that
     * this is a deliberate, security-sensitive mutation — the only legitimate
     * caller is UserService.changePassword, which itself verifies the current
     * password with PasswordEncoder.matches BEFORE calling this method.
     */
    public void updatePasswordHash(String newPasswordHash) {
        this.passwordHash = newPasswordHash;
    }
}
