package version

// Overridden at build time with -ldflags.
var (
	Version = "0.3.0"
	Commit  = "unknown"
	Date    = "unknown"
)

func String() string {
	return Version + " (commit " + Commit + ", built " + Date + ")"
}
