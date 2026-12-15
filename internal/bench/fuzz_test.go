package bench

import (
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func FuzzScorerPluginResponse(f *testing.F) {
	f.Add([]byte(`{"protocol":"oap.plugin.v1","scorer":"eval","verdict":"PASS","score":1.0,"summary":"ok"}`))
	f.Add([]byte(`{"protocol":"oap.plugin.v1","verdict":"AMBIGUOUS","score":0.5,"needs_human_gate":true}`))
	f.Add([]byte(`{"protocol":"oap.plugin.v1","verdict":"FAIL","score":0.0}`))
	f.Add([]byte(`{"protocol":"wrong","verdict":"PASS","score":1.0}`))
	f.Add([]byte(`not-json`))

	backstop := security.NewSecretBackstop()
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := parseScorerPluginResponse(data, "fuzz", backstop, nil)
		if err == nil {
			if verr := res.Validate(); verr != nil {
				t.Fatalf("accepted invalid scorer result: %v (%+v)", verr, res)
			}
			if res.Score < 0 || res.Score > 1 {
				t.Fatalf("score out of [0,1]: %v", res.Score)
			}
		}
	})
}
