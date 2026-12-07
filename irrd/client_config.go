package irrd

import "time"

type clientConfig struct {
	sources         []string
	identify        string
	disableIdentify bool
	localAddr       string
	dialTimeout     time.Duration
	ioTimeout       time.Duration
	pipelineWindow  int
	maxPayloadBytes int
	sequential      bool
}
