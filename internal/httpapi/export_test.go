package httpapi

import (
	"bufio"
	"io"
	"net/http"

	"github.com/jonreyna/bgpsieve"
)

// ExportProblemTypeURI exposes problemTypeURI to the external httpapi_test package.
func ExportProblemTypeURI(problemType string) string { return problemTypeURI(problemType) }

// ExportWriteProblem exposes writeProblem to the external httpapi_test package.
func ExportWriteProblem(writer http.ResponseWriter, status int, problemType, detail string) {
	writeProblem(writer, status, problemType, detail)
}

// ExportToBatchProblem exposes toBatchProblem to the external httpapi_test package.
func ExportToBatchProblem(err error) *BatchProblem { return toBatchProblem(err) }

// ExportRetryAfterSeconds exposes retryAfterSeconds to the external httpapi_test package.
func ExportRetryAfterSeconds(err error) int64 { return retryAfterSeconds(err) }

// WriteGenerateJSON streams env as generateJSON does, entries from res, for
// the external httpapi_test package.
func WriteGenerateJSON(writer io.Writer, env *GenerateResponse, res *bgpsieve.Result, withEntries bool) error {

	body, err := newGenerateJSON(env, res, withEntries)
	if err != nil {
		return err
	}

	bw := bufio.NewWriter(writer)
	if err := body.writeTo(bw); err != nil {
		return err
	}

	return bw.Flush()
}

// NewWriterLimited exposes newWriteLimit to the external httpapi_test package.
func NewWriterLimited(w io.Writer, maxBytes int) io.Writer { return newWriteLimit(w, maxBytes) }
