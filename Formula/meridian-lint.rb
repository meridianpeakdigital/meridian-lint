class MeridianLint < Formula
  desc "Zero-egress infrastructure security, AST & compliance CLI scanner (Runbook v5.6 parity)"
  homepage "https://meridianpeakdigital.com/tools"
  url "https://github.com/meridianpeakdigital/homebrew-tap/releases/download/v2.8.0/meridian-lint-2.8.0.tar.gz"
  sha256 "b73a60353ea3c51f474642cdc39a062878f2ef38e283f7ada530caf165b109eb"
  license "MIT"
  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"meridian-lint/meridian-lint"
  end
  test do
    assert_match "2.8.0", shell_output("#{bin}/meridian-lint --version")
  end
end
