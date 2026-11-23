package config

// PluginsConfig configures startup-only runtime vendor template plugins.
type PluginsConfig struct {
	// TemplateDir optionally points to a read-only directory of *.tmpl vendor
	// template files loaded once at startup.
	TemplateDir string `yaml:"template_dir"`
}
