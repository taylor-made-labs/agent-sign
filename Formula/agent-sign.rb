class AgentSign < Formula
  desc "Deterministic commit signing & identity multiplexer for AI coding agents"
  homepage "https://github.com/taylor-made-labs/agent-sign"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/taylor-made-labs/agent-sign/releases/download/v0.1.0/agent-sign-aarch64-apple-darwin.tar.gz"
      # sha256 "<TO_BE_COMPUTED_ON_RELEASE>"
    else
      url "https://github.com/taylor-made-labs/agent-sign/releases/download/v0.1.0/agent-sign-x86_64-apple-darwin.tar.gz"
      # sha256 "<TO_BE_COMPUTED_ON_RELEASE>"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/taylor-made-labs/agent-sign/releases/download/v0.1.0/agent-sign-x86_64-unknown-linux-gnu.tar.gz"
      # sha256 "<TO_BE_COMPUTED_ON_RELEASE>"
    end
  end

  # Lisa's programs, with agent-sign's old names as links. (The global `git`
  # link is a known problem, left for the release work; see the Lisa
  # assessment, finding on the formula.)
  def install
    bin.install "bin/lisad"
    bin.install "bin/lisa"
    bin.install "bin/lisa-ssh-sign"
    bin.install "bin/lisa-git"
    bin.install_symlink bin/"lisad" => "agent-signd"
    bin.install_symlink bin/"lisa" => "agent-sign"
    bin.install_symlink bin/"lisa-git" => "agent-git"
    (bin/"git").install_symlink bin/"lisa-git"
  end

  service do
    run [opt_bin/"lisad"]
    keep_alive true
    log_path var/"log/agent-signd.log"
    error_log_path var/"log/agent-signd.err.log"
  end

  def post_install
    system "#{bin}/lisad", "setup"
  end

  test do
    assert_match "lisa", shell_output("#{bin}/lisa --version 2>&1")
  end
end
