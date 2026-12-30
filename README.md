# Groups and curves in the code of open-source projects

Which groups of a key exchange, and which curves for new keys, do open-source projects write into their own code and settings?

`tools/find.py` reads `projects.tsv` (the projects of [cbom-examples](https://github.com/quantumsequrity/cbom-examples), at the commits that stand there), takes the source of each from GitHub, and writes every place that names a group or a curve, with six lines around it. It decides nothing: which place is a fixed choice, an option or a test has to be read.

Copies of other projects inside a source (folders such as `vendor` and `third_party`) are left out. The projects did not make or check this.
