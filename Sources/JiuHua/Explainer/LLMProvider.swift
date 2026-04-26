import Foundation

/// Slim LLM seam JiuHua exposes for the optional `LLMExplainer`. Each
/// platform shell wires its own implementation: iOS LatchApp adapts
/// the existing `LLMProviderRegistry` (Claude / OpenAI / xAI / local
/// MLX), Mac LatchMac will mirror that, future Linux gateways could
/// hit a self-hosted Ollama. JiuHua itself never depends on any
/// specific LLM SDK.
///
/// The protocol is deliberately tiny — one method that takes the two
/// halves of a chat request and returns raw assistant text. Anything
/// richer (streaming, tool use, model picker) lives in the platform
/// adapter, not here, because the explainer treats the LLM as a
/// stateless text-in / text-out oracle.
public protocol VerdictLLMProvider: Sendable {
    /// Send `system` + `user` to the model and return the raw
    /// assistant reply. Throws on transport / API errors so the
    /// `LLMExplainer` can decide whether to fall back to its
    /// rule-based explainer.
    func complete(system: String, user: String) async throws -> String
}
