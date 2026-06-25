// Copyright (c) 2026 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"log/slog"
	"os"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Standard OTel env var. When unset, tracing is disabled and the gateway
// behaves exactly as before (no exporter, no spans, no overhead).
const otelEndpointEnvVariable = "OTEL_EXPORTER_OTLP_ENDPOINT"

// tracer is the package-level tracer used for manual spans. Before initTracer
// runs (or when tracing is disabled) the global provider is a no-op, so this is
// always safe to call.
var tracer trace.Tracer = otel.Tracer("github.com/cloudflare/app-gateway-go")

// initTracer configures a global OpenTelemetry tracer provider exporting via
// OTLP/HTTP. The exporter reads its destination and auth from the standard
// OTEL_* environment variables (OTEL_EXPORTER_OTLP_ENDPOINT,
// OTEL_EXPORTER_OTLP_HEADERS, etc.).
//
// Tracing is enabled only when OTEL_EXPORTER_OTLP_ENDPOINT is set; otherwise
// this is a no-op and returns a no-op shutdown function.
func initTracer(ctx context.Context, serviceName string) (func(context.Context) error, error) {
	if os.Getenv(otelEndpointEnvVariable) == "" {
		slog.Info("OpenTelemetry tracing disabled (no OTEL_EXPORTER_OTLP_ENDPOINT set)")
		return func(context.Context) error { return nil }, nil
	}

	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(attribute.String("service.name", serviceName)),
		resource.WithFromEnv(),       // OTEL_RESOURCE_ATTRIBUTES, OTEL_SERVICE_NAME
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return nil, err
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	tracer = tp.Tracer("github.com/cloudflare/app-gateway-go")

	slog.Info("OpenTelemetry tracing enabled", "service", serviceName)
	return tp.Shutdown, nil
}
