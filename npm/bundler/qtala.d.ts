/* tslint:disable */
/* eslint-disable */

export class IdentityKeypair {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    clear(): void;
    sign(message: Uint8Array | number[]): Uint8Array;
    readonly public: Uint8Array;
    readonly secret: Uint8Array;
}

export class InitiatedSession {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    take_session(): Session;
    readonly handshake: Uint8Array;
}

export class Keypair {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    take_secret_handle(): SecretKeyHandle;
    readonly public: Uint8Array;
    /**
     * Prefer take_secret_handle(); this copies secret bytes to JS.
     */
    readonly secret: Uint8Array;
}

/**
 * Opaque secret-key handle. Secret bytes never leave WASM memory
 * except via explicit export_secret(). Zeroized on drop/free().
 */
export class SecretKeyHandle {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    clear(): void;
    decrypt(ciphertext: Uint8Array | number[]): Uint8Array;
    decrypt_authenticated(recipient_public: Uint8Array | number[], sender_identity_public: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;
    decrypt_with_context(context: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;
    decrypt_with_min_level(ciphertext: Uint8Array | number[], min_level: string): Uint8Array;
    /**
     * DEPRECATED for runtime use: prefer handle methods so secret bytes stay in WASM memory.
     */
    export_secret(): Uint8Array;
    session_accept(handshake: Uint8Array | number[]): Session;
}

/**
 * Forward-secret session (per-message ratchet, in-order only).
 */
export class Session {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    recv(ciphertext: Uint8Array | number[]): Uint8Array;
    recv_rekey_offer(wire: Uint8Array | number[]): Uint8Array;
    recv_rekey_response(wire: Uint8Array | number[]): void;
    rekey_offer(): Uint8Array;
    send(message: Uint8Array | number[]): Uint8Array;
    readonly epoch: bigint;
}

/**
 * Overwrite a JS-owned buffer copy with zeros.
 */
export function clear_buffer(buf: Uint8Array): void;

export function decrypt(secret: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;

export function decrypt_authenticated(recipient_secret: Uint8Array | number[], recipient_public: Uint8Array | number[], sender_identity_public: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;

export function decrypt_with_context(secret: Uint8Array | number[], context: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;

export function encrypt(_public: Uint8Array | number[], message: Uint8Array | number[]): Uint8Array;

export function encrypt_authenticated(recipient_public: Uint8Array | number[], sender_identity_secret: Uint8Array | number[], message: Uint8Array | number[]): Uint8Array;

export function encrypt_padded(_public: Uint8Array | number[], message: Uint8Array | number[]): Uint8Array;

export function encrypt_with_context(_public: Uint8Array | number[], context: Uint8Array | number[], message: Uint8Array | number[]): Uint8Array;

export function fingerprint(_public: Uint8Array | number[]): Uint8Array;

export function identity_keypair(): IdentityKeypair;

export function import_secret_handle(secret: Uint8Array | number[]): SecretKeyHandle;

export function keypair(): Keypair;

/**
 * Generate a keypair for a difficulty level: "lite", "compact", "balanced", or "max" (default).
 * "lite" is X25519 only and is NOT quantum-safe.
 */
export function keypair_level(level: string): Keypair;

export function keypair_with_suite(suite: number): Keypair;

export function session_accept(recipient_secret: Uint8Array | number[], handshake: Uint8Array | number[]): Session;

export function session_initiate(recipient_public: Uint8Array | number[]): InitiatedSession;

export function sign(identity_secret: Uint8Array | number[], message: Uint8Array | number[]): Uint8Array;

export function unwrap_secret(wrapped: Uint8Array | number[], passphrase: Uint8Array | number[]): Uint8Array;

export function upgrade_secret_blob(secret: Uint8Array | number[]): Uint8Array;

export function verify(identity_public: Uint8Array | number[], message: Uint8Array | number[], signature: Uint8Array | number[]): void;

export function wrap_secret(secret: Uint8Array | number[], passphrase: Uint8Array | number[]): Uint8Array;
