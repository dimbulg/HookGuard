class Hookguard < Formula
  desc "Zero-GC Rust & Go bidirectional webhook OS, HA cluster, 12 Event Sinks & embeddable portal"
  homepage "https://github.com/dimbulg/HookGuard"
  version "0.8.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/dimbulg/HookGuard/releases/download/v#{version}/hookguard_#{version}_darwin_arm64.tar.gz"
    end
    on_intel do
      url "https://github.com/dimbulg/HookGuard/releases/download/v#{version}/hookguard_#{version}_darwin_amd64.tar.gz"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/dimbulg/HookGuard/releases/download/v#{version}/hookguard_#{version}_linux_arm64.tar.gz"
    end
    on_intel do
      url "https://github.com/dimbulg/HookGuard/releases/download/v#{version}/hookguard_#{version}_linux_amd64.tar.gz"
    end
  end

  def install
    bin.install "hookguard"
  end

  test do
    assert_match "hookguard #{version}", shell_output("#{bin}/hookguard version")
  end
end
