package com.desHub.desHub.auth;

/*
 * Enum of roles a self-registering user is allowed to choose.
 *
 * Deliberately a SUBSET of the application-wide Role enum: ADMIN is
 * excluded so that no value posted from the registration form can grant
 * administrative privileges to the registrant. Because Spring's data binder
 * rejects strings that do not name an enum constant of the target type, a
 * malicious POST body such as 'desiredRole=ADMIN' is refused at the binder
 * layer — never reaching the service, never being mapped to the application
 * Role. This is type-level privilege-escalation prevention.
 */
public enum SelectableRole {
    ARTIST,
    VISITOR
}
