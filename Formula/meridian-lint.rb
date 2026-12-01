class MeridianLint < Formula
  desc "Zero-egress infrastructure security, AST & compliance CLI scanner"
  homepage "https://meridianpeakdigital.com/tools"
  url "https://github.com/meridianpeakdigital/homebrew-tap/releases/download/v2.5.0/meridian-lint-2.5.0.tar.gz"
  sha256 "5edf1012a0c7125de1c253383445a75727cacf9b5417b1ba9d2292ffe47e5c0e"
  license "MIT"
  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"meridian-lint/meridian-lint"
  end
  test do
    assert_match "2.5.0", shell_output("#{bin}/meridian-lint --version")
  end
end
