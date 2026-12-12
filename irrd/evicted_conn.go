package irrd

type evictedConn struct {
	pc      *pooledConn
	reason  string
	backend string
}
