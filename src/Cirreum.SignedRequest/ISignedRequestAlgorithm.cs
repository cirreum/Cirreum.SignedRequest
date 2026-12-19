namespace Cirreum.SignedRequest;

/// <summary>
/// A signing and verification algorithm for signed requests, selected by its <see cref="AlgorithmId"/>.
/// </summary>
/// <remarks>
/// HMAC-SHA256 is built in. Register more implementations with DI as stateless singletons and
/// <see cref="SignedRequestAlgorithmResolver"/> finds them when verifying. The outbound signer uses HMAC-SHA256 only.
/// </remarks>
public interface ISignedRequestAlgorithm {

	/// <summary>
	/// Canonical algorithm identifier (e.g., <c>"hmac-sha256"</c>, <c>"ed25519"</c>).
	/// Carried on the wire so the verifier picks the right algorithm; case-sensitive.
	/// </summary>
	string AlgorithmId { get; }

	/// <summary>
	/// Verifies <paramref name="signature"/> against <paramref name="canonicalInput"/>
	/// using <paramref name="keyMaterial"/>. Returns <see langword="true"/> only when
	/// the signature is valid under this algorithm and key.
	/// </summary>
	/// <param name="canonicalInput">The signed-over bytes (canonicalization is the
	/// algorithm's responsibility; the input here is already canonicalized).</param>
	/// <param name="signature">The signature bytes as carried on the request.</param>
	/// <param name="keyMaterial">The verification key material — symmetric secret for
	/// HMAC algorithms, public key bytes for asymmetric algorithms.</param>
	bool Verify(ReadOnlySpan<byte> canonicalInput, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> keyMaterial);

	/// <summary>
	/// Produces a signature over <paramref name="canonicalInput"/> using
	/// <paramref name="keyMaterial"/>. Used by signer-side tooling and outbound HTTP
	/// signers; server-side scheme handlers call <see cref="Verify"/> instead.
	/// </summary>
	/// <param name="canonicalInput">The bytes to sign (canonicalization is the
	/// algorithm's responsibility; the input here is already canonicalized).</param>
	/// <param name="keyMaterial">The signing key material — symmetric secret for HMAC
	/// algorithms, private key bytes for asymmetric algorithms.</param>
	byte[] Sign(ReadOnlySpan<byte> canonicalInput, ReadOnlySpan<byte> keyMaterial);

}
