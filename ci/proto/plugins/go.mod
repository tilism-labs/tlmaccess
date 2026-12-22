module github.com/tilism-labs/tlmaccess/ci/proto/plugins

go 1.27.0

toolchain go1.27.5

tool (
	connectrpc.com/connect/v2/cmd/protoc-gen-connect-go
	google.golang.org/protobuf/cmd/protoc-gen-go
)

require (
	connectrpc.com/connect/v2 v2.2.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
