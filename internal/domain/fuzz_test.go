package domain_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func FuzzPublicationReceiptTargets(f *testing.F) {
	f.Add("https://github.com/org/repo/pull/1", "https://api.github.com", "https://github.com/org/repo.git", "org/repo", "api=https://api.github.com|remote=https://github.com/org/repo.git")
	f.Add("https://user:pass@github.com/org/repo/pull/1", "https://api.github.com?sig=1", "ext::sh -c id", "user:pass@github.com:org/repo.git", "remote=ext::sh -c id")
	f.Add("local://pr/1", "http://127.0.0.1:8080", "file:///tmp/repo.git", "/tmp/repo#1.git", "remote=/tmp/repo#1.git|repo=./repo?1")
	f.Add("https://host/pr/1#frag", "ftp://api.example.com", "ssh://:22/repo.git", "dir/a::b", "https://user:tok@host/r.git")

	f.Fuzz(func(t *testing.T, prURL, apiBase, remote, repo, canon string) {
		if len(prURL) > 256 || len(apiBase) > 256 || len(remote) > 256 || len(repo) > 256 || len(canon) > 512 {
			return
		}
		pub := domain.Publication{
			PRURL:           prURL,
			APIBaseURL:      apiBase,
			Remote:          remote,
			Repo:            repo,
			CanonicalTarget: canon,
		}
		if err := pub.ValidateReceiptTargets(); err == nil {
			// Accepted receipt URLs must never carry query strings or fragments.
			if strings.ContainsAny(strings.TrimSpace(prURL), "?#") {
				t.Fatalf("ValidateReceiptTargets accepted pr_url with query/fragment: %q", prURL)
			}
			if strings.ContainsAny(strings.TrimSpace(apiBase), "?#") {
				t.Fatalf("ValidateReceiptTargets accepted api_base_url with query/fragment: %q", apiBase)
			}
		}

		// RedactUnsafeReceiptTargets must always yield a receipt that passes ValidateReceiptTargets.
		redacted := pub
		redacted.RedactUnsafeReceiptTargets()
		if err := redacted.ValidateReceiptTargets(); err != nil {
			t.Fatalf("RedactUnsafeReceiptTargets left invalid targets (%+v): %v", redacted, err)
		}
	})
}
