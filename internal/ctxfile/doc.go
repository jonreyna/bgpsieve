// Package ctxfile reads files in a way that stops when a context ends.
//
// [ReadFile] reads a whole file, up to a size limit, checking its context
// between chunks. When the context ends during a read blocked on a pipe or
// FIFO, ReadFile closes the file to cut the read short. This lets a command's
// --timeout cover reading the files it was given, such as VRP and SLURM
// inputs and the --previous output, without the caller managing goroutines.
//
// Opening itself can't be interrupted: os.Open on a FIFO blocks until a writer
// opens it. Callers that refuse anything but regular files should check with
// [os.Stat] before calling ReadFile, and again in its check function.
package ctxfile
