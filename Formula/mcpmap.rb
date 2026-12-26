class Mcpmap < Formula
  desc "Passive-first external attack surface discovery for MCP, A2A and AI-agent endpoints"
  homepage "https://github.com/Amirhosseing/mcpmap"
  version "0.5.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.5.1/mcpmap_0.5.1_darwin_arm64.tar.gz"
      sha256 "e3cf05b0e7f53dc7dc97e502812340a8fe9aa98f1578020535c1d6f337f3f6df"
    else
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.5.1/mcpmap_0.5.1_darwin_amd64.tar.gz"
      sha256 "689e6a06e289ebae2795908f0141ccd62d22715b112600ec3dc7811750f1435d"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.5.1/mcpmap_0.5.1_linux_arm64.tar.gz"
      sha256 "89ce1d00eecc0326610dfd82621105cb30ee96faef2a1a36fc93ab26cf8adfbd"
    else
      url "https://github.com/Amirhosseing/mcpmap/releases/download/v0.5.1/mcpmap_0.5.1_linux_amd64.tar.gz"
      sha256 "33b364129808fa20d47b770a05d03c6b1434836ee6b49c7e0a1a87de89786183"
    end
  end

  def install
    bin.install Dir["*/mcpmap"].first => "mcpmap"
  end

  test do
    assert_match "mcpmap 0.5.1", shell_output("#{bin}/mcpmap version")
  end
end
