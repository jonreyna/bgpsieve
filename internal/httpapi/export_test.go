package httpapi

import (
	"bufio"
	"io"

	"github.com/jonreyna/bgpsieve"
)

// ProblemTypeURI exposes problemTypeURI to the external httpapi_test package.
var ProblemTypeURI = problemTypeURI

// WriteProblem exposes writeProblem to the external httpapi_test package.
var WriteProblem = writeProblem

// ToBatchProblem exposes toBatchProblem to the external httpapi_test package.
var ToBatchProblem = toBatchProblem

// RetryAfterSeconds exposes retryAfterSeconds to the external httpapi_test package.
var RetryAfterSeconds = retryAfterSeconds

// WriteGenerateJSON streams env as generateJSON does, entries from res, for
// the external httpapi_test package.
func WriteGenerateJSON(w io.Writer, env *GenerateResponse, res *bgpsieve.Result, withEntries bool) error {

	body, err := newGenerateJSON(env, res, withEntries)
	if err != nil {
		return err
	}

	bw := bufio.NewWriter(w)
	if err := body.writeTo(bw); err != nil {
		return err
	}

	return bw.Flush()
}

// NewWriterLimited exposes newWriterLimited to the external httpapi_test package.
func NewWriterLimited(w io.Writer, maxBytes int) io.Writer { return newWriterLimited(w, maxBytes) }
