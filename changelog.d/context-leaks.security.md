- Redacts more of the secrets that sit in a template, a `.properties` or INI line, or a `.env`
  value. A Helm-style `password: {{ .Values.pw | default "…" }}` and `"password": {{ … }}` are now
  redacted, a `{% if %}…{% endif %}` statement and the rest of its line are redacted whole, and so
  are templates back to back (`{{ a }}{{ b }}`). The value of a lowercase or dotted key at the start
  of a line (`password=abc #c`, `spring.datasource.password=abc #c`) runs to the line end, as Java
  reads it, continued after a `\` at the line end; only `DB_PASSWORD=abc #c`, YAML and a quoted key
  (`"password": abc #c`) keep a trailing ` #` comment visible. `$NAME` is left alone only after an
  uppercase key (`PASSWORD=$PROD_DB`), `#{x}` is a secret in `.env` and shell values, and
  `password2=` is a secret key. `{{- x -}}`, `<%= x -%>` and `<%== x %>` are
  placeholders again. erk is a best effort, not a guarantee.
