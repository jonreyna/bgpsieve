package main

import (
	"time"

	"github.com/jonreyna/bgpsieve"
)

type rpkiCLIConfig struct {
	vrpsSource    string
	slurmPath     string
	useIRRSource  bool
	maxAge        time.Duration
	maxBytes      int64
	dropInvalid   bool
	unknownPolicy bgpsieve.UnknownOriginPolicy
}
