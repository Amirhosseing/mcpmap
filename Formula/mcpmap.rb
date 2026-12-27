class Mcpmap < Formula
  desc "Passive-first external attack surface discovery for MCP, A2A and AI-agent endpoints"
  homepage "https://github.com/Amirhosseing/mcpmap"
  version "0.6.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.6.0/mcpmap_0.6.0_darwin_arm64.tar.gz"
      sha256 "40287e606e07e367235894029b8770d6670d1aeb09cc834f7bb6fbee2ef70899"
    else
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.6.0/mcpmap_0.6.0_darwin_amd64.tar.gz"
      sha256 "1fea4f90a773b6069b6e71d05d29a8a71663062236abca5eac86c6c764b06279"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.6.0/mcpmap_0.6.0_linux_arm64.tar.gz"
      sha256 "2d6c8f7be7f4f8b4350879abd0c361d2374aac331fee9664e56860c8813d29ed"
    else
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.6.0/mcpmap_0.6.0_linux_amd64.tar.gz"
      sha256 "41fdcece2cff4d374c8a928000cdd9d7f77861724e97690e76e7a6538b7ec8ec"
    end
  end

  def install
    bin.install Dir["*/mcpmap"].first => "mcpmap"
  end

  test do
    assert_match "mcpmap 0.6.0", shell_output("#{bin}/mcpmap version")
  end
end
