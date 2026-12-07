package irrd

import (
	"container/list"
	"time"
)

type pooledConn struct {
	key      poolKey
	backend  string
	client   *Client
	lastUsed time.Time
	lruElem  *list.Element
}
