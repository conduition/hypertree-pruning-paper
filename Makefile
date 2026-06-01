hypertree-pruning.pdf: hypertree-pruning.tex refs.bib Makefile
	pdflatex hypertree-pruning
	bibtex hypertree-pruning
	pdflatex hypertree-pruning
	pdflatex hypertree-pruning

.PHONY: clean
clean:
	rm -f hypertree-pruning.aux
	rm -f hypertree-pruning.dvi
	rm -f hypertree-pruning.bcf
	rm -f hypertree-pruning.log
	rm -f hypertree-pruning.out
	rm -f hypertree-pruning.blg
	rm -f hypertree-pruning.bbl
	rm -f hypertree-pruning.run.xml
	rm -f hypertree-pruning.pdf
