namespace Cirreum.SignedRequest.Tests;

using System.Net.Http;

/// <summary>
/// The signer refuses input no verifier can accept, and leaves the request as it was.
/// </summary>
public sealed class OutboundSignerInputTests {

	private const string KeyId = "svc-a";
	private const string Secret = "super-secret-signing-key";

	private static HttpRequestMessage NewRequest() =>
		new(HttpMethod.Post, "https://api.example.com/orders") { Content = new StringContent("{}") };

	private static async Task ShouldRefuse(string keyId, OutboundSigningOptions? options = null) {
		var request = NewRequest();

		var act = () => request.SignRequestAsync(keyId, Secret, options);

		await act.Should().ThrowAsync<ArgumentException>();
		request.Headers.Should().BeEmpty();
	}

	[Theory]
	[InlineData("a\nb")]
	[InlineData("a\r\nX-Injected: 1")]
	[InlineData("a\tb")]
	[InlineData("cl\u00e9")]
	public async Task A_key_id_or_tag_that_cannot_be_a_header_value_is_refused(string value) {
		await ShouldRefuse(value);
		await ShouldRefuse(KeyId, new() { Tag = value });
	}

	[Theory]
	[InlineData(null)]
	[InlineData("")]
	[InlineData("my sig")]
	[InlineData("a=b")]
	[InlineData("a\r\nX-Injected: 1")]
	public Task A_signature_label_the_parser_rejects_is_refused(string? label) =>
		ShouldRefuse(KeyId, new() { SignatureLabel = label! });

	[Theory]
	[InlineData]
	[InlineData("")]
	[InlineData("@method", "Content-Digest")]
	[InlineData("@method", "@method")]
	public Task Covered_components_the_parser_rejects_are_refused(params string[] components) =>
		ShouldRefuse(KeyId, new() { CoveredComponents = components });

	[Theory]
	[InlineData(-300)]
	[InlineData(0)]
	[InlineData(0.5)]
	public Task An_expiry_under_one_second_is_refused(double seconds) =>
		ShouldRefuse(KeyId, new() { ExpiresAfter = TimeSpan.FromSeconds(seconds) });

	[Fact]
	public async Task Quotes_and_backslashes_in_a_key_id_round_trip() {
		var request = await NewRequest().SignRequestAsync("a \"b\" \\c", Secret);

		SignatureWireParser.TryParse(
			request.Headers.GetValues(SignedRequestHeaders.SignatureInput).Single(),
			request.Headers.GetValues(SignedRequestHeaders.Signature).Single(),
			out var entries).Should().BeTrue();
		entries[0].KeyId.Should().Be("a \"b\" \\c");
	}

	[Fact]
	public async Task A_digest_already_on_the_content_is_replaced() {
		var request = NewRequest();
		request.Content!.Headers.TryAddWithoutValidation(SignedRequestHeaders.ContentDigest, "sha-256=:old:");

		await request.SignRequestAsync(KeyId, Secret);

		request.Content.Headers.Contains(SignedRequestHeaders.ContentDigest).Should().BeFalse();
		request.Headers.GetValues(SignedRequestHeaders.ContentDigest).Should().ContainSingle();
	}

}
