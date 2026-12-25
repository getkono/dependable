# Template for Formula/dependable.rb in getkono/homebrew-tap. The "update-tap" job in
# release-plz.yml fills in the version and the four SHA-256 values and pushes the result.
class Dependable < Formula
  desc "Check dependencies for updates and known vulnerabilities"
  homepage "https://github.com/getkono/dependable"
  version "__VERSION__"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/getkono/dependable/releases/download/v#{version}/dependable-aarch64-apple-darwin.tar.gz"
      sha256 "__SHA256_AARCH64_APPLE_DARWIN__"
    end
    on_intel do
      url "https://github.com/getkono/dependable/releases/download/v#{version}/dependable-x86_64-apple-darwin.tar.gz"
      sha256 "__SHA256_X86_64_APPLE_DARWIN__"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/getkono/dependable/releases/download/v#{version}/dependable-aarch64-unknown-linux-musl.tar.gz"
      sha256 "__SHA256_AARCH64_UNKNOWN_LINUX_MUSL__"
    end
    on_intel do
      url "https://github.com/getkono/dependable/releases/download/v#{version}/dependable-x86_64-unknown-linux-musl.tar.gz"
      sha256 "__SHA256_X86_64_UNKNOWN_LINUX_MUSL__"
    end
  end

  def install
    bin.install "dependable"
  end

  test do
    assert_match "dependable #{version}", shell_output("#{bin}/dependable --version")
  end
end
