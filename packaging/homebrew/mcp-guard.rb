class McpGuard < Formula
  desc "Zero-dependency security proxy, DLP scanner, and policy firewall for MCP servers"
  homepage "https://github.com/4sails/mcp-guard"
  url "https://github.com/4sails/mcp-guard/archive/refs/tags/v1.1.1.tar.gz"
  license "MIT"

  depends_on "node"

  def install
    libexec.install "package.json", "mcp-guard.schema.json", "LICENSE", "bin", "src"
    chmod 0755, libexec/"bin/mcp-guard.mjs"
    bin.install_symlink libexec/"bin/mcp-guard.mjs" => "mcp-guard"
  end

  test do
    assert_match "mcp-guard v#{version}", shell_output("#{bin}/mcp-guard --version")
    assert_match "Secrets & PII redacted:", shell_output("#{bin}/mcp-guard demo")
  end
end
