package httpapi

import "context"

type telemetryKeyType struct{}

type requestTelemetry struct {
	vendor      string
	generation  string
	prefixesV4  int
	prefixesV6  int
	asns        int
	irrdQueries int
	cacheStatus string
	err         error
	aborted     bool
}

func withRequestTelemetry(ctx context.Context) (context.Context, *requestTelemetry) {

	tel := &requestTelemetry{
		vendor:      "unknown",
		generation:  "unknown",
		cacheStatus: "MISS",
	}

	return context.WithValue(ctx, telemetryKeyType{}, tel), tel
}

func requestTelemetryFromContext(ctx context.Context) *requestTelemetry {

	tel, ok := ctx.Value(telemetryKeyType{}).(*requestTelemetry)
	if !ok {
		return nil
	}

	return tel
}
