package audit

import (
	"github.com/0xv1n/macnoise/internal/redact"
	"github.com/0xv1n/macnoise/pkg/module"
)

// EventRedaction keeps the managed projection separate from raw telemetry.
type EventRedaction struct {
	Values                        *redact.Values
	HasUnpublishedSensitiveOutput func() bool
}

func (r *Record) redact(values *redact.Values, unknownOutput bool) {
	text := values.String
	if unknownOutput {
		// The event can carry values a generator publishes later. Mask free text
		// in its audit projection without holding the raw event for later.
		text = func(value string) string {
			if value == "" {
				return ""
			}
			return module.RedactedValue
		}
	}
	r.Message = text(r.Message)
	redactFile := func(f *OCSFFile) {
		if f != nil {
			f.Name = text(f.Name)
			f.Path = text(f.Path)
		}
	}
	redactFile(r.File)
	redactFile(r.FileResult)
	if r.Job != nil {
		r.Job.Name = text(r.Job.Name)
		redactFile(r.Job.File)
	}
	if r.Process != nil {
		process := *r.Process
		process.Name = text(process.Name)
		process.Path = text(process.Path)
		process.CmdLine = text(process.CmdLine)
		r.Process = &process
	}
	for _, endpoint := range []*OCSFEndpoint{r.SrcEndpoint, r.DstEndpoint} {
		if endpoint != nil {
			if text(endpoint.IP) != endpoint.IP {
				endpoint.IP = ""
			}
			endpoint.Hostname = text(endpoint.Hostname)
			endpoint.Domain = text(endpoint.Domain)
		}
	}
	if r.HTTPRequest != nil && r.HTTPRequest.URL != nil {
		url := r.HTTPRequest.URL.URLString
		if unknownOutput || values.Value(url) == module.RedactedValue {
			r.HTTPRequest.URL.URLString = module.RedactedValue
			if r.DstEndpoint != nil {
				r.DstEndpoint = &OCSFEndpoint{Hostname: module.RedactedValue}
			}
		} else {
			r.HTTPRequest.URL.URLString = text(url)
		}
	}
	if r.Query != nil {
		r.Query.Hostname = text(r.Query.Hostname)
	}
	if r.Clipboard != nil {
		r.Clipboard.Name = text(r.Clipboard.Name)
	}
	if unmapped, ok := r.Unmapped.(UnmappedData); ok {
		unmapped.PrereqError = values.String(unmapped.PrereqError)
		unmapped.CleanupError = values.String(unmapped.CleanupError)
		if len(unmapped.Params) > 0 {
			params := make(map[string]any, len(unmapped.Params))
			for name, value := range unmapped.Params {
				params[name] = values.Value(value)
			}
			unmapped.Params = params
		}
		if unmapped.Subject != nil {
			subject := redactedSubject(*unmapped.Subject, text)
			unmapped.Subject = &subject
		}
		r.Unmapped = unmapped
	}
}

func redactedSubject(subject module.Subject, text func(string) string) module.Subject {
	switch {
	case subject.Process != nil:
		process := *subject.Process
		process.Name = text(process.Name)
		process.Executable = text(process.Executable)
		process.Command = text(process.Command)
		subject.Process = &process
	case subject.File != nil:
		f := *subject.File
		f.Name = text(f.Name)
		f.Path = text(f.Path)
		subject.File = &f
	case subject.Network != nil:
		network := *subject.Network
		network.Address = text(network.Address)
		network.Domain = text(network.Domain)
		network.URL = text(network.URL)
		subject.Network = &network
	case subject.Service != nil:
		service := *subject.Service
		service.Name = text(service.Name)
		service.Path = text(service.Path)
		service.Domain = text(service.Domain)
		subject.Service = &service
	case subject.Resource != nil:
		resource := *subject.Resource
		resource.Name = text(resource.Name)
		resource.Path = text(resource.Path)
		subject.Resource = &resource
	}
	return subject
}
