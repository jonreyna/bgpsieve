package expand

type objectKind uint8

const (
	kindASSet objectKind = iota + 1
	kindRouteSet
	kindASN
	kindPrefix
	kindPrefixRange
)
