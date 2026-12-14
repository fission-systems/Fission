fission_cli --contract v1 decomp inventory --name shipping_cost --json | jq '{ok, contract} + (.data[0] | {name, address, engine_used, mapped_lines: (.line_mappings | length)})'
