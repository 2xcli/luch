package domain

import "testing"

func testEndpoint(id, name string) Endpoint {
	return Endpoint{ID: id, Name: name, Protocol: ProtocolVLESS, Address: "example.test:443", Link: "vless://secret"}
}

func TestManualSelectionUsesStableIdentity(t *testing.T) {
	catalog := NewCatalog()
	if err := catalog.AddManual(testEndpoint("one", "first")); err != nil {
		t.Fatal(err)
	}
	if err := catalog.AddManual(testEndpoint("two", "second")); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select(ManualSource, 2); err != nil {
		t.Fatal(err)
	}

	catalog.Sources[0].Endpoints[0], catalog.Sources[0].Endpoints[1] = catalog.Sources[0].Endpoints[1], catalog.Sources[0].Endpoints[0]
	source, endpoint, ok := catalog.SelectedEndpoint()
	if !ok || source.Name != ManualSource || endpoint.ID != "two" {
		t.Fatalf("selection did not survive reorder: source=%+v endpoint=%+v ok=%v", source, endpoint, ok)
	}
}

func TestRemoveSelectedManualEndpointClearsSelection(t *testing.T) {
	catalog := NewCatalog()
	if err := catalog.AddManual(testEndpoint("one", "first")); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select(ManualSource, 1); err != nil {
		t.Fatal(err)
	}
	if err := catalog.RemoveManual("first"); err != nil {
		t.Fatal(err)
	}
	if catalog.Selected != nil {
		t.Fatalf("selection was not cleared: %+v", catalog.Selected)
	}
}

func TestCatalogRejectsDuplicateManualLink(t *testing.T) {
	catalog := NewCatalog()
	if err := catalog.AddManual(testEndpoint("same", "first")); err != nil {
		t.Fatal(err)
	}
	if err := catalog.AddManual(testEndpoint("same", "second")); err == nil {
		t.Fatal("duplicate endpoint identity was accepted")
	}
}

func TestCatalogAcceptsNamedSubscriptionSource(t *testing.T) {
	catalog := NewCatalog()
	source := Source{Name: "main", Kind: SourceSubscription, SubscriptionURL: "https://example.test/sub", Endpoints: []Endpoint{testEndpoint("remote", "Germany")}}
	if err := catalog.AddSource(source); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAddSourceRejectsDuplicateEndpointIdentity(t *testing.T) {
	catalog := NewCatalog()
	endpoint := testEndpoint("same-id", "same")
	err := catalog.AddSource(Source{
		Name:            "work",
		Kind:            SourceSubscription,
		SubscriptionURL: "https://example.test/sub",
		Endpoints:       []Endpoint{endpoint, endpoint},
	})
	if err == nil {
		t.Fatal("source with duplicate endpoint identity was accepted")
	}
}

func TestReplaceSourcePreservesOrClearsStableSelection(t *testing.T) {
	catalog := NewCatalog()
	source := Source{
		Name: "main", Kind: SourceSubscription, SubscriptionURL: "https://example.test/sub",
		Endpoints: []Endpoint{testEndpoint("one", "Первый"), testEndpoint("two", "Второй")},
	}
	if err := catalog.AddSource(source); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select("main", 2); err != nil {
		t.Fatal(err)
	}
	source.Endpoints = []Endpoint{testEndpoint("two", "Переименован"), testEndpoint("three", "Третий")}
	if err := catalog.ReplaceSource(source); err != nil {
		t.Fatal(err)
	}
	_, endpoint, ok := catalog.SelectedEndpoint()
	if !ok || endpoint.ID != "two" || endpoint.Name != "Переименован" {
		t.Fatalf("selection after replacement = %+v ok=%v", endpoint, ok)
	}
	source.Endpoints = []Endpoint{testEndpoint("three", "Третий")}
	if err := catalog.ReplaceSource(source); err != nil {
		t.Fatal(err)
	}
	if catalog.Selected != nil {
		t.Fatalf("missing selection was retained: %+v", catalog.Selected)
	}
}

func TestRemoveSubscriptionClearsSelection(t *testing.T) {
	catalog := NewCatalog()
	source := Source{
		Name: "main", Kind: SourceSubscription, SubscriptionURL: "https://example.test/sub",
		Endpoints: []Endpoint{testEndpoint("one", "Server")},
	}
	if err := catalog.AddSource(source); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select("main", 1); err != nil {
		t.Fatal(err)
	}
	if err := catalog.RemoveSource("main"); err != nil {
		t.Fatal(err)
	}
	if catalog.Selected != nil {
		t.Fatalf("selection remained: %+v", catalog.Selected)
	}
}
