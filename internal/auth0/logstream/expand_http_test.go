package logstream

import (
	"maps"
	"testing"

	"github.com/auth0/go-auth0"
	"github.com/auth0/go-auth0/management"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// httpLogStreamData builds a *schema.ResourceData for an HTTP log stream whose GetRawConfig()
// holds the given sink attribute values and null for every other attribute.
// A nil state marks a new resource.
func httpLogStreamData(
	t *testing.T,
	sinkConfig map[string]cty.Value,
	state *terraform.InstanceState,
	attrDiffs map[string]*terraform.ResourceAttrDiff,
) *schema.ResourceData {
	t.Helper()

	sm := schema.InternalMap(NewResource().Schema)
	attrTypes := sm.CoreConfigSchema().ImpliedType().AttributeTypes()

	vals := make(map[string]cty.Value, len(attrTypes))
	for name, ty := range attrTypes {
		vals[name] = cty.NullVal(ty)
	}
	vals["name"] = cty.StringVal("http-log-stream")
	vals["type"] = cty.StringVal(management.LogStreamTypeHTTP)

	sinkType := attrTypes["sink"].ElementType()
	sinkVals := make(map[string]cty.Value, len(sinkType.AttributeTypes()))
	for name, ty := range sinkType.AttributeTypes() {
		sinkVals[name] = cty.NullVal(ty)
	}
	maps.Copy(sinkVals, sinkConfig)
	vals["sink"] = cty.ListVal([]cty.Value{cty.ObjectVal(sinkVals)})

	diff := &terraform.InstanceDiff{RawConfig: cty.ObjectVal(vals), Attributes: attrDiffs}

	data, err := sm.Data(state, diff)
	require.NoError(t, err)

	if state == nil {
		data.MarkNewResource()
	}

	return data
}

func existingHTTPLogStreamState(woVersion string) *terraform.InstanceState {
	return &terraform.InstanceState{
		ID: "lst_123",
		Attributes: map[string]string{
			"id":                                   "lst_123",
			"name":                                 "http-log-stream",
			"type":                                 management.LogStreamTypeHTTP,
			"sink.#":                               "1",
			"sink.0.http_endpoint":                 "https://example.com/logs",
			"sink.0.http_authorization_wo_version": woVersion,
		},
	}
}

func expandedHTTPSink(t *testing.T, data *schema.ResourceData) *management.LogStreamSinkHTTP {
	t.Helper()

	logStream := expandLogStream(data)
	sink, ok := logStream.Sink.(*management.LogStreamSinkHTTP)
	require.True(t, ok, "expected an HTTP sink, got %T", logStream.Sink)

	return sink
}

func TestExpandLogStreamSinkHTTPAuthorization(t *testing.T) {
	endpoint := cty.StringVal("https://example.com/logs")

	t.Run("it sends http_authorization when the write-only field is not used", func(t *testing.T) {
		data := httpLogStreamData(t, map[string]cty.Value{
			"http_endpoint":      endpoint,
			"http_authorization": cty.StringVal("Bearer legacy"),
		}, nil, nil)

		assert.Equal(t, "Bearer legacy", expandedHTTPSink(t, data).GetAuthorization())
	})

	t.Run("it sends http_authorization_wo on create", func(t *testing.T) {
		data := httpLogStreamData(t, map[string]cty.Value{
			"http_endpoint":                 endpoint,
			"http_authorization_wo":         cty.StringVal("Bearer wo-v1"),
			"http_authorization_wo_version": cty.NumberIntVal(1),
		}, nil, nil)

		assert.Equal(t, "Bearer wo-v1", expandedHTTPSink(t, data).GetAuthorization())
	})

	t.Run("it omits authorization on update when the version is unchanged", func(t *testing.T) {
		data := httpLogStreamData(t, map[string]cty.Value{
			"http_endpoint":                 endpoint,
			"http_authorization_wo":         cty.StringVal("Bearer wo-v1"),
			"http_authorization_wo_version": cty.NumberIntVal(1),
		}, existingHTTPLogStreamState("1"), nil)

		assert.Nil(t, expandedHTTPSink(t, data).Authorization)
	})

	t.Run("it sends http_authorization_wo on update when the version changes", func(t *testing.T) {
		data := httpLogStreamData(t, map[string]cty.Value{
			"http_endpoint":                 endpoint,
			"http_authorization_wo":         cty.StringVal("Bearer wo-v2"),
			"http_authorization_wo_version": cty.NumberIntVal(2),
		}, existingHTTPLogStreamState("1"), map[string]*terraform.ResourceAttrDiff{
			"sink.0.http_authorization_wo_version": {Old: "1", New: "2"},
		})

		assert.Equal(t, "Bearer wo-v2", expandedHTTPSink(t, data).GetAuthorization())
	})
}

func TestFlattenLogStreamSinkHTTPAuthorization(t *testing.T) {
	apiSink := &management.LogStreamSinkHTTP{
		Endpoint:      auth0.String("https://example.com/logs"),
		Authorization: auth0.String("Bearer from-api"),
	}

	t.Run("it stores http_authorization when the write-only field is not used", func(t *testing.T) {
		data := schema.TestResourceDataRaw(t, NewResource().Schema, map[string]interface{}{})

		result, ok := flattenLogStreamSinkHTTP(data, apiSink).(map[string]interface{})
		require.True(t, ok)

		assert.Equal(t, "Bearer from-api", result["http_authorization"])
		assert.NotContains(t, result, "http_authorization_wo_version")
	})

	t.Run("it keeps the authorization out of state when the write-only field is used", func(t *testing.T) {
		data := schema.TestResourceDataRaw(t, NewResource().Schema, map[string]interface{}{
			"name": "http-log-stream",
			"type": management.LogStreamTypeHTTP,
			"sink": []interface{}{
				map[string]interface{}{
					"http_endpoint":                 "https://example.com/logs",
					"http_authorization_wo_version": 3,
				},
			},
		})

		result, ok := flattenLogStreamSinkHTTP(data, apiSink).(map[string]interface{})
		require.True(t, ok)

		assert.NotContains(t, result, "http_authorization")
		assert.NotContains(t, result, "http_authorization_wo")
		assert.Equal(t, 3, result["http_authorization_wo_version"])
	})
}
