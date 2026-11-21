package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime/trace"
	"strings"

	"github.com/gookit/color"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/attribute"
	otelTrace "go.opentelemetry.io/otel/trace"
	"golang.org/x/xerrors"

	"github.com/gitpod-io/leeway/pkg/leeway"
	"github.com/gitpod-io/leeway/pkg/leeway/telemetry"
)

const (
	// EnvvarWorkspaceRoot names the environment variable we check for the workspace root path
	EnvvarWorkspaceRoot = "LEEWAY_WORKSPACE_ROOT"

	// EnvvarRemoteCacheBucket configures a bucket name. This enables the use of RemoteStorage
	EnvvarRemoteCacheBucket = "LEEWAY_REMOTE_CACHE_BUCKET"

	// EnvvarRemoteCacheStorage configures a Remote Storage Provider. Default is GCP
	EnvvarRemoteCacheStorage = "LEEWAY_REMOTE_CACHE_STORAGE"

	// EnvvarSLSACacheVerification enables SLSA verification for cached artifacts
	EnvvarSLSACacheVerification = "LEEWAY_SLSA_CACHE_VERIFICATION"

	// EnvvarSLSASourceURI configures the expected source URI for SLSA verification
	EnvvarSLSASourceURI = "LEEWAY_SLSA_SOURCE_URI"

	// EnvvarSLSASourceRef restricts SLSA verification to an exact source ref
	EnvvarSLSASourceRef = "LEEWAY_SLSA_SOURCE_REF"

	// EnvvarSLSARequireAttestation requires SLSA attestations (missing/invalid → build locally)
	EnvvarSLSARequireAttestation = "LEEWAY_SLSA_REQUIRE_ATTESTATION"

	// EnvvarEnableInFlightChecksums enables in-flight checksumming of cache artifacts
	EnvvarEnableInFlightChecksums = "LEEWAY_ENABLE_IN_FLIGHT_CHECKSUMS"

	// EnvvarDockerExportToCache controls whether Docker images are exported to cache instead of pushed directly
	EnvvarDockerExportToCache = "LEEWAY_DOCKER_EXPORT_TO_CACHE"

	// EnvvarDefaultCacheLevel sets the default cache level
	EnvvarDefaultCacheLevel = "LEEWAY_DEFAULT_CACHE_LEVEL"

	// EnvvarSegmentKey configures Segment analytics key
	EnvvarSegmentKey = "LEEWAY_SEGMENT_KEY"

	// EnvvarTrace enables tracing output
	EnvvarTrace = "LEEWAY_TRACE"

	// EnvvarProvenanceKeypath configures provenance key path
	EnvvarProvenanceKeypath = "LEEWAY_PROVENANCE_KEYPATH"

	// EnvvarExperimental enables experimental features
	EnvvarExperimental = "LEEWAY_EXPERIMENTAL"

	// EnvvarMaxSigningConcurrency configures maximum concurrent signing operations
	EnvvarMaxSigningConcurrency = "LEEWAY_MAX_SIGNING_CONCURRENCY"

	// EnvvarSigningRetryAttempts configures retry attempts for transient signing failures
	EnvvarSigningRetryAttempts = "LEEWAY_SIGNING_RETRY_ATTEMPTS"
)

const (
	bashCompletionFunc = `__leeway_parse_get()
{
    local leeway_output out
    if leeway_output=$(leeway collect 2>/dev/null); then
        out=($(echo "${leeway_output}" | awk '{print $1}'))
        COMPREPLY=( $( compgen -W "${out[*]}" -- "$cur" ) )
    fi
}

__leeway_get_resource()
{
    __leeway_parse_get
    if [[ $? -eq 0 ]]; then
        return 0
    fi
}

__leeway_custom_func() {
    case ${last_command} in
        leeway_build | leeway_describe)
            __leeway_get_resource
            return
            ;;
        *)
            ;;
    esac
}
`
)

var (
	workspace string
	buildArgs []string
	verbose   bool
	variant   string

	// commandSpan is the root span for the current command execution
	commandSpan otelTrace.Span
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "leeway",
	Short: "A caching meta-build system",
	Long: color.Render(`<light_yellow>Leeway is a heavily caching build system</> for Go, Yarn and Docker projects. It knows three core concepts:
  Workspace: the workspace is the root of all operations. All component names are relative to this path. No relevant
             file must be placed outside the workspace. The workspace root is marked with a WORKSPACE file.
  Component: a component is single piece of standalone software. Every folder in the workspace which contains a BUILD file
             is a component. Components are identifed by their path relative to the workspace root.
  Package:   packages are the buildable unit in leeway. Every component can define multiple packages in its build file.
             Packages are identified by their name prefixed with the component name, e.g. some-component:pkg

<white>Configuration</>
Leeway is configured exclusively through the WORKSPACE/BUILD files and environment variables. The following environment
variables have an effect on leeway:
         <light_blue>LEEWAY_WORKSPACE_ROOT</>  Contains the path where to look for a WORKSPACE file. Can also be set using --workspace.
   <light_blue>LEEWAY_REMOTE_CACHE_STORAGE</>  Defines the remote caching storage provider. Valid values are "GCP" and "AWS". Defaults to "GCP".
    <light_blue>LEEWAY_REMOTE_CACHE_BUCKET</>  Enables remote caching using GCP or S3 buckets. Required credentials depend on the storage provider:
                               - GCP: leeway expects "gsutil" in the path configured and authenticated so that it can work with the bucket.
                               - AWS: leeway expects that AWS credentials have been provided and with read/write access to the S3 bucket.
                                 For details on configuring AWS credentials see https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html
              <light_blue>LEEWAY_CACHE_DIR</>  Location of the local build cache. The directory does not have to exist yet.
              <light_blue>LEEWAY_BUILD_DIR</>  Working location of leeway (i.e. where the actual builds happen). This location will see heavy I/O
                                which makes it advisable to place this on a fast SSD or in RAM.
             <light_blue>LEEWAY_YARN_MUTEX</>  Configures the mutex flag leeway will pass to yarn. Defaults to "network".
                                See https://yarnpkg.com/lang/en/docs/cli/#toc-concurrency-and-mutex for possible values.
    <light_blue>LEEWAY_DEFAULT_CACHE_LEVEL</>  Sets the default cache level for builds. Defaults to "remote".
<light_blue>LEEWAY_SLSA_CACHE_VERIFICATION</>  Enables SLSA verification for cached artifacts (true/false).
        <light_blue>LEEWAY_SLSA_SOURCE_URI</>  Expected source URI for SLSA verification (github.com/owner/repo).
<light_blue>LEEWAY_SLSA_REQUIRE_ATTESTATION</>  Require valid attestations; missing/invalid → build locally (true/false).
<light_blue>LEEWAY_ENABLE_IN_FLIGHT_CHECKSUMS</>  Enable checksumming of cache artifacts (true/false).
<light_blue>LEEWAY_SIGNING_RETRY_ATTEMPTS</>  Retry attempts for transient Sigstore/Rekor signing failures.
           <light_blue>LEEWAY_EXPERIMENTAL</>  Enables experimental leeway features and commands.
`),
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if verbose {
			log.SetLevel(log.DebugLevel)
		}

		// Initialize OpenTelemetry tracing if endpoint is configured
		otelEndpoint, _ := cmd.Flags().GetString("otel-endpoint")
		if otelEndpoint != "" {
			telemetry.SetLeewayVersion(leeway.Version)

			otelInsecure, _ := cmd.Flags().GetBool("otel-insecure")
			if err := telemetry.Initialize(cmd.Context(), otelEndpoint, otelInsecure); err != nil {
				log.WithError(err).Warn("failed to initialize OpenTelemetry tracer")
			} else {
				// Parse trace context if provided
				traceParent, _ := cmd.Flags().GetString("trace-parent")
				traceState, _ := cmd.Flags().GetString("trace-state")

				parentCtx := cmd.Context()
				if traceParent != "" {
					if err := telemetry.ValidateTraceParent(traceParent); err != nil {
						log.WithError(err).Warn("invalid trace-parent format")
					} else if ctx, err := telemetry.ParseTraceContext(traceParent, traceState); err != nil {
						log.WithError(err).Warn("failed to parse trace context")
					} else {
						parentCtx = ctx
					}
				}

				// Create command span and update command context
				var ctx context.Context
				ctx, commandSpan = telemetry.StartSpan(parentCtx, "leeway.command",
					attribute.String("leeway.version", leeway.Version),
					attribute.String("leeway.command", cmd.Name()),
				)
				cmd.SetContext(ctx)
			}
		}
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		telemetry.FinishSpan(commandSpan, nil)
		if err := telemetry.Shutdown(context.Background()); err != nil {
			log.WithError(err).Warn("failed to shutdown tracer provider")
		}
	},
	BashCompletionFunction: bashCompletionFunc,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	tp := os.Getenv(EnvvarTrace)
	if tp != "" {
		f, err := os.OpenFile(tp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
		if err != nil {
			log.WithError(err).Fatal("cannot start trace but LEEWAY_TRACE is set")
			return
		}
		defer func() { _ = f.Close() }()
		err = trace.Start(f)
		if err != nil {
			log.WithError(err).Fatal("cannot start trace but LEEWAY_TRACE is set")
			return
		}
		defer trace.Stop()

		defer trace.StartRegion(context.Background(), "main").End()
	}

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	workspaceRoot := os.Getenv(EnvvarWorkspaceRoot)
	if workspaceRoot == "" {
		var err error
		workspaceRoot, err = leeway.DiscoverWorkspaceRoot()
		if err != nil {
			log.WithError(err).Debug("cannot determine workspace root - defaulting to .")
			workspaceRoot = "."
		} else {
			log.WithField("workspace", workspaceRoot).Debug("found workspace root")
		}
	}

	rootCmd.PersistentFlags().StringVarP(&workspace, "workspace", "w", workspaceRoot, "Workspace root")
	rootCmd.PersistentFlags().StringArrayVarP(&buildArgs, "build-arg", "D", []string{}, "pass arguments to BUILD files")
	rootCmd.PersistentFlags().StringVar(&variant, "variant", "", "selects a package variant")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enables verbose logging")
	rootCmd.PersistentFlags().Bool("dut", false, "used for testing only - doesn't actually do anything")

	// OpenTelemetry tracing flags
	rootCmd.PersistentFlags().String("otel-endpoint", os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"), "OpenTelemetry OTLP endpoint URL for tracing (defaults to $OTEL_EXPORTER_OTLP_ENDPOINT)")
	rootCmd.PersistentFlags().Bool("otel-insecure", os.Getenv("OTEL_EXPORTER_OTLP_INSECURE") == "true", "Disable TLS for OTLP endpoint (for local development only, defaults to $OTEL_EXPORTER_OTLP_INSECURE)")
	rootCmd.PersistentFlags().String("trace-parent", os.Getenv("TRACEPARENT"), "W3C Trace Context traceparent header for distributed tracing (defaults to $TRACEPARENT)")
	rootCmd.PersistentFlags().String("trace-state", os.Getenv("TRACESTATE"), "W3C Trace Context tracestate header for distributed tracing (defaults to $TRACESTATE)")
}

func getWorkspace() (leeway.Workspace, error) {
	args, err := getBuildArgs()
	if err != nil {
		return leeway.Workspace{}, err
	}

	return leeway.FindWorkspace(workspace, args, variant, os.Getenv(EnvvarProvenanceKeypath))
}

func getBuildArgs() (leeway.Arguments, error) {
	if len(buildArgs) == 0 {
		return nil, nil
	}

	res := make(leeway.Arguments)
	for _, arg := range buildArgs {
		segs := strings.Split(arg, "=")
		if len(segs) < 2 {
			return nil, xerrors.Errorf("invalid build argument (format is key=value): %s", arg)
		}
		res[segs[0]] = strings.Join(segs[1:], "=")
	}
	return res, nil
}

func addExperimentalCommand(parent, child *cobra.Command) {
	if os.Getenv(EnvvarExperimental) != "true" {
		return
	}

	parent.AddCommand(child)
}
