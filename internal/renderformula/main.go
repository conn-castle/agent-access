// Command renderformula writes the Homebrew formula for a numbered CLI release.
package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"text/template"

	"github.com/conn-castle/agent-access/internal/semver"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: renderformula vX.Y.Z dist")
	}
	tag := os.Args[1]
	v, err := semver.Parse(tag)
	if err != nil || tag != "v"+v.String() {
		log.Fatalf("expected stable release tag, got %q", tag)
	}
	data := map[string]string{
		"Version":        v.String(),
		"ReleaseBaseURL": "https://github.com/conn-castle/agent-access/releases/download/" + tag,
	}
	for key, platform := range map[string]string{
		"DarwinARM64SHA": "darwin_arm64",
		"LinuxARM64SHA":  "linux_arm64",
		"LinuxAMD64SHA":  "linux_amd64",
	} {
		name := "agent-access_" + v.String() + "_" + platform + ".tar.gz"
		archive, err := os.ReadFile(filepath.Join(os.Args[2], name))
		if err != nil {
			log.Fatal(err)
		}
		data[key] = fmt.Sprintf("%x", sha256.Sum256(archive))
	}
	if err := formula.Execute(os.Stdout, data); err != nil {
		log.Fatal(err)
	}
}

var formula = template.Must(template.New("formula").Option("missingkey=error").Parse(`class AgentAccess < Formula
  desc "Hosted cross-device authentication relay CLI for AI agents"
  homepage "https://agent-access.dev/"
  # Intel macOS loads this URL too, then stops at the arm64 requirement below.
  url "{{ .ReleaseBaseURL }}/agent-access_{{ .Version }}_darwin_arm64.tar.gz"
  sha256 "{{ .DarwinARM64SHA }}"
  license :cannot_represent # PolyForm Perimeter 1.0.1

  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    on_arm do
      url "{{ .ReleaseBaseURL }}/agent-access_{{ .Version }}_linux_arm64.tar.gz"
      sha256 "{{ .LinuxARM64SHA }}"
    end

    on_intel do
      url "{{ .ReleaseBaseURL }}/agent-access_{{ .Version }}_linux_amd64.tar.gz"
      sha256 "{{ .LinuxAMD64SHA }}"
    end
  end

  def install
    bin.install "agent-access"
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/agent-access version").chomp
  end
end
`))
