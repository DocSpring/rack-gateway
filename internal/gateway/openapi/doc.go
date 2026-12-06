package openapi

//go:generate sh -c "cd ../../../ && go run github.com/swaggo/swag/cmd/swag init -g cmd/gateway/main.go -o internal/gateway/openapi/generated --outputTypes json --parseDependency --parseInternal"
