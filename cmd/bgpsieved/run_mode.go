package main

type runMode int

const (
	modeServe runMode = iota
	modeValidate
	modePrint
	modeVersion
)
