package irrd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const maxHeaderLineBytes = 4096

// NormalizeAddr parses addr ("host", "host:port", "2001:db8::1", "[::1]:43")
// and returns a canonical "host:port" string defaulting to [DefaultPort] (43).
func NormalizeAddr(addr string) (string, error) {

	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("%w: empty server address", ErrInvalidCommand)
	}

	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("%w: invalid address %q", ErrInvalidCommand, addr)
		}

		return net.JoinHostPort(host, port), nil
	}

	// Bracketed bare IPv6 literal without port (e.g. "[::1]").
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		inner := addr[1 : len(addr)-1]
		if ip, err := netip.ParseAddr(inner); err == nil && ip.Zone() == "" {
			return net.JoinHostPort(inner, DefaultPort), nil
		}

		return "", fmt.Errorf("%w: invalid bracketed address %q", ErrInvalidCommand, addr)
	}

	// Bare IPv6 address (e.g. "::1" or "2001:db8::1").
	if ip, err := netip.ParseAddr(addr); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("%w: zoned address not supported %q", ErrInvalidCommand, addr)
		}

		return net.JoinHostPort(addr, DefaultPort), nil
	}

	if strings.ContainsRune(addr, ':') {
		return "", fmt.Errorf("%w: invalid address %q", ErrInvalidCommand, addr)
	}

	return net.JoinHostPort(addr, DefaultPort), nil
}

// CanonicalSources validates and normalizes an ordered list of IRRd source
// names into a comma-separated string suitable for the !s command and pool
// bucket keying. Source ordering is preserved because IRRd evaluates sources
// in priority order.
func CanonicalSources(sources []string) (string, error) {

	if len(sources) == 0 {
		return "", nil
	}

	var normalized []string
	for _, entry := range sources {
		for part := range strings.SplitSeq(entry, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}

			if err := validateSourceToken(token); err != nil {
				return "", err
			}

			normalized = append(normalized, strings.ToUpper(token))
		}
	}

	return strings.Join(normalized, ","), nil
}

// CanonicalExcludeSets validates and normalizes an ordered list of IRRd set
// names into a comma-separated string suitable for the !e<sets> command.
// Duplicates are removed while preserving order.
func CanonicalExcludeSets(sets []string) (string, error) {

	if len(sets) == 0 {
		return "", nil
	}

	seen := make(map[string]struct{}, len(sets))
	normalized := make([]string, 0, len(sets))
	for _, entry := range sets {
		for part := range strings.SplitSeq(entry, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}

			if err := validateExcludeToken(token); err != nil {
				return "", err
			}

			upper := strings.ToUpper(token)
			if _, dup := seen[upper]; dup {
				continue
			}

			seen[upper] = struct{}{}
			normalized = append(normalized, upper)
		}
	}

	return strings.Join(normalized, ","), nil
}

func validateExcludeToken(token string) error {

	for i := range len(token) {
		ch := token[i]
		if ch <= 0x20 || ch >= 0x7F {
			return fmt.Errorf("%w: forbidden character in exclude set %q", ErrInvalidCommand, token)
		}
	}

	return nil
}

func validateSourceToken(token string) error {

	for i := range len(token) {
		ch := token[i]
		if ch <= 0x20 || ch >= 0x7F {
			return fmt.Errorf("%w: forbidden character in source %q", ErrInvalidSource, token)
		}
	}

	return nil
}

func validateCommand(cmd string) error {

	if cmd == "" {
		return fmt.Errorf("%w: empty command", ErrInvalidCommand)
	}

	for i := range len(cmd) {
		ch := cmd[i]
		if ch < 0x20 || ch == 0x7F {
			return fmt.Errorf("%w: control character 0x%02x in command", ErrInvalidCommand, ch)
		}
	}

	return nil
}

func readLineBounded(br *bufio.Reader) (string, error) {

	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxHeaderLineBytes {
			return "", fmt.Errorf("%w: line exceeds %d bytes", ErrMalformedReply, maxHeaderLineBytes)
		}

		if err == nil {
			var line string
			if len(buf) == 0 {
				line = string(frag)
			} else {
				buf = append(buf, frag...)
				line = string(buf)
			}

			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			return line, nil
		}

		if errors.Is(err, bufio.ErrBufferFull) {
			buf = append(buf, frag...)
			continue
		}

		return "", fmt.Errorf("read reply line: %w", err)
	}
}

func readResponse(reader *bufio.Reader, maxPayloadBytes int) (Response, error) {
	return readBounded(context.Background(), reader, maxPayloadBytes, new(workBudget))
}

func readBounded(ctx context.Context, reader *bufio.Reader, maxPayloadBytes int, budget *workBudget) (Response, error) {

	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}

	line, err := readLineBounded(reader)
	if err != nil {
		return Response{}, err
	}

	if line == "" {
		return Response{}, fmt.Errorf("%w: empty reply line", ErrMalformedReply)
	}

	switch line[0] {
	case 'A':
		return readAResponse(ctx, reader, line[1:], maxPayloadBytes, budget)

	case 'C':
		return Response{Code: 'C'}, nil

	case 'D':
		return Response{Code: 'D'}, nil

	case 'E':
		return Response{Code: 'E', Message: strings.TrimSpace(line[1:])}, nil

	case 'F':
		return Response{Code: 'F', Message: strings.TrimSpace(line[1:])}, nil

	default:
		return Response{}, fmt.Errorf("%w: unexpected code %q", ErrMalformedReply, line)
	}
}

func parseAReplyLength(lenStr string, maxPayloadBytes int) (int, error) {

	if lenStr == "" {
		return 0, fmt.Errorf("%w: missing length in A reply", ErrMalformedReply)
	}

	for i := range len(lenStr) {
		if lenStr[i] < '0' || lenStr[i] > '9' {
			return 0, fmt.Errorf("%w: non-numeric length %q in A reply", ErrMalformedReply, lenStr)
		}
	}

	payloadLen, err := strconv.Atoi(lenStr)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			if declaredLen, parseErr := strconv.ParseInt(lenStr, 10, 64); parseErr == nil {
				return 0, fmt.Errorf(
					"%w: declared %d bytes exceeds limit %d", ErrPayloadTooLarge, declaredLen, maxPayloadBytes,
				)
			}
		}

		return 0, fmt.Errorf("%w: invalid length %q in A reply", ErrMalformedReply, lenStr)
	}

	if payloadLen > maxPayloadBytes {
		return 0, fmt.Errorf(
			"%w: declared %d bytes exceeds limit %d", ErrPayloadTooLarge, payloadLen, maxPayloadBytes,
		)
	}

	return payloadLen, nil
}

func readAResponse(
	ctx context.Context, reader *bufio.Reader, lenStr string, maxPayloadBytes int, budget *workBudget,
) (Response, error) {

	payloadLen, err := parseAReplyLength(lenStr, maxPayloadBytes)
	if err != nil {
		return Response{}, err
	}

	if limitErr := charge(&budget.bytes, payloadLen, maxBytes, "payload bytes"); limitErr != nil {
		return Response{}, limitErr
	}

	tokens, err := readTokens(ctx, reader, int64(payloadLen), budget)
	if err != nil {
		return Response{}, err
	}

	trailer, err := readLineBounded(reader)
	if err != nil {
		return Response{}, fmt.Errorf("read A trailing status: %w", err)
	}

	if trailer == "" {
		return Response{}, fmt.Errorf("%w: empty trailing status after A payload", ErrMalformedReply)
	}

	switch trailer[0] {
	case 'C':
		return Response{
			Code:         'A',
			Tokens:       tokens,
			PayloadBytes: payloadLen,
		}, nil

	case 'E', 'F':
		return Response{
			Code:         trailer[0],
			PayloadBytes: payloadLen,
			Message:      strings.TrimSpace(trailer[1:]),
		}, nil

	default:
		return Response{}, fmt.Errorf("%w: unexpected trailing status %q after A payload", ErrMalformedReply, trailer)
	}
}

func readTokens(ctx context.Context, reader *bufio.Reader, length int64, budget *workBudget) ([]string, error) {

	payload := &io.LimitedReader{R: reader, N: length}
	scanner := bufio.NewScanner(payload)
	scanner.Split(bufio.ScanWords)
	var tokens []string
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(tokens) >= maxReplyTokens {
			return nil, fmt.Errorf("%w: reply exceeded %d tokens", ErrPayloadTooLarge, maxReplyTokens)
		}

		if err := charge(&budget.tokens, 1, maxTokens, "tokens"); err != nil {
			return nil, err
		}

		tokens = append(tokens, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: oversized token", ErrPayloadTooLarge)
		}

		return nil, fmt.Errorf("read A payload: %w", err)
	}

	if payload.N != 0 {
		return nil, fmt.Errorf("read A payload: %w", io.ErrUnexpectedEOF)
	}

	return tokens, nil
}
