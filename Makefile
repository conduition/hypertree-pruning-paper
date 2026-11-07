hypertree-pruning.pdf: *.tex img/*.tex refs.bib Makefile
	mkdir -p figures
	pdflatex -shell-escape -halt-on-error hypertree-pruning
	bibtex hypertree-pruning
	pdflatex -shell-escape -halt-on-error hypertree-pruning
	pdflatex -shell-escape -halt-on-error hypertree-pruning

.PHONY: clean
clean:
	rm -rf figures
	rm -f hypertree-pruning.aux
	rm -f hypertree-pruning.dvi
	rm -f hypertree-pruning.bcf
	rm -f hypertree-pruning.log
	rm -f hypertree-pruning.out
	rm -f hypertree-pruning.blg
	rm -f hypertree-pruning.bbl
	rm -f hypertree-pruning.run.xml
	rm -f hypertree-pruning.pdf
