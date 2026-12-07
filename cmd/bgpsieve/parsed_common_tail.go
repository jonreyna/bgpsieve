package main

import (
	"time"
)

type parsedCommonTail struct {
	match    string
	sources  []string
	timeout  time.Duration
	objects  []string
	stoplist []string
	addr     string
	rpki     rpkiCLIConfig
}
