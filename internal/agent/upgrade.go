package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lifnaio/lifna-pod/internal/ops"
	"github.com/lifnaio/lifna-pod/internal/upgrade"
)

// UpgradeCapability replaces this agent with a newer signed release.
const UpgradeCapability = "agent.upgrade@1"

// upgradePause is how long jobs wait for the updater to restart the agent before carrying on without it.
const upgradePause = 10 * time.Minute

// upgradeAgent stages the release and reports success; the restart only starts after Core has the
// result, so the job never dies half-reported. A rerun on the new version is a no-op.
func (a *Agent) upgradeAgent() ops.Handler {
	return func(ctx context.Context, raw json.RawMessage, r ops.Reporter) (map[string]any, error) {
		var p upgrade.Params
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if _, err := p.Validate(a.Arch); err != nil {
			return nil, err
		}
		if upgrade.Bare(p.Version) == upgrade.Bare(Version) {
			return map[string]any{"scheduled": false, "version": Version, "message": "already running " + p.Version}, nil
		}
		r.Progress("download "+p.Version, 20)
		if _, err := upgrade.Stage(ctx, a.Downloads, a.Store.Dir, a.Arch, Version, p); err != nil {
			return nil, err
		}
		r.Log("info", fmt.Sprintf("downloaded and checked %s for linux/%s; the agent restarts on it in a moment", p.Version, a.Arch))
		return map[string]any{"scheduled": true, "version": p.Version, "from": Version}, nil
	}
}

func (a *Agent) handOverUpgrade() {
	if err := upgrade.Commit(a.Store.Dir); err != nil {
		a.Logger.Error("could not hand the upgrade to the updater", "error", err)
		return
	}
	a.jobsPausedUntil.Store(a.Now().Add(upgradePause).Unix())
	a.Logger.Info("upgrade handed to the updater; pausing jobs until it restarts the agent")
}

func (a *Agent) jobsPaused() bool {
	return a.Now().Unix() < a.jobsPausedUntil.Load()
}
