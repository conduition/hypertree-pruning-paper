hypertree-pruning.pdf: *.tex img/*.tex refs.bib Makefile
	pdflatex -halt-on-error hypertree-pruning
	bibtex hypertree-pruning
	pdflatex -halt-on-error hypertree-pruning
	pdflatex -halt-on-error hypertree-pruning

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
