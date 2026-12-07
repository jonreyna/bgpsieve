package rpki

type rawVRPDocument struct {
	Metadata *rawVRPMetadata `json:"metadata"`
	ROAs     []rawROAEntry   `json:"roas"`
}
