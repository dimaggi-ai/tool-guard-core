# Content generation rules

The [bundle](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/examples/content-gen/README.md) separates text, image and
audio tools. Match the tool names and groups to the names your runner sends.
Set `prompt_field` to the submitted text and edit `forbidden` for each tool.
A model label can be wrong. Include both acceptable and unacceptable examples
when you test a change.

The [classifier](creating-policies.md#checks) passes selected data to its
configured backend. Check that the backend may receive those fields.
A timeout or invalid answer counts as a match. Set the rule effect with
that failure case in mind. A policy test alone does not run the model.
