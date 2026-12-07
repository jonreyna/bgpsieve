package format

type customTokenKind uint8

const (
	tokLiteral customTokenKind = iota + 1
	tokNetwork
	tokMaskLen
	tokAggLow
	tokAggHigh
	tokName
	tokMask
	tokInvMask
)
