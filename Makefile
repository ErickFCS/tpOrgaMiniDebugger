# Nombre del ejecutable final
OBJETIVO = tracer

# Carpetas del proyecto
CARPETA_FUENTES = src
CARPETA_LIB = lib
CARPETA_OBJETOS = build
CARPETA_PAQUETES = packages

# Compilador y banderas
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -I$(CARPETA_LIB)

# Librerias del proyecto (sin extension)
LIBS = memoria breakpoints trazado

# Objetos de las librerias y del main
OBJS_LIB = $(addprefix $(CARPETA_OBJETOS)/,$(addsuffix .o,$(LIBS)))
OBJ_MAIN = $(CARPETA_OBJETOS)/main.o

.PHONY: all clean empaquetarFuente empaquetarInforme empaquetarEjecutable

all: $(OBJETIVO)

# Enlaza el main con los objetos de las librerias
$(OBJETIVO): $(OBJ_MAIN) $(OBJS_LIB)
	$(CC) $(CFLAGS) -o $@ $^

# Main: busca sus fuentes en src/
$(CARPETA_OBJETOS)/main.o: $(CARPETA_FUENTES)/main.c | $(CARPETA_OBJETOS)
	$(CC) $(CFLAGS) -c $< -o $@

# Librerias: buscan sus fuentes en lib/
$(CARPETA_OBJETOS)/%.o: $(CARPETA_LIB)/%.c | $(CARPETA_OBJETOS)
	$(CC) $(CFLAGS) -c $< -o $@

$(CARPETA_OBJETOS):
	mkdir -p $(CARPETA_OBJETOS)

clean:
	rm -rf $(CARPETA_OBJETOS) $(OBJETIVO)

informe.pdf: informe.typ
	typst compile informe.typ informe.pdf

empaquetar: $(CARPETA_PAQUETES)/fuente.zip $(CARPETA_PAQUETES)/informe.zip $(CARPETA_PAQUETES)/ejecutables.zip $(CARPETA_PAQUETES)/proyecto.zip

$(CARPETA_PAQUETES)/fuente.zip: $(CARPETA_FUENTES)/main.c $(CARPETA_LIB)/* Makefile instrucciones_compilacion.txt instrucciones_ejecucion.txt | $(CARPETA_PAQUETES)
	zip $@ $^

$(CARPETA_PAQUETES)/informe.zip: informe.pdf instrucciones_compilacion.txt instrucciones_ejecucion.txt | $(CARPETA_PAQUETES)
	zip $@ $^

$(CARPETA_PAQUETES)/ejecutables.zip: $(OBJETIVO) Bomba instrucciones_ejecucion.txt | $(CARPETA_PAQUETES)
	zip $@ $^

$(CARPETA_PAQUETES)/proyecto.zip: $(OBJETIVO) $(CARPETA_FUENTES)/main.c $(CARPETA_LIB)/* Imagenes .clang-format .clangd .gitignore Bomba compile_flags.txt EnunciadoTP_2c2026.pdf informe.pdf informe.typ instrucciones_compilacion.txt instrucciones_ejecucion.txt LICENSE Makefile | $(CARPETA_PAQUETES)
	zip $@ -r $^

$(CARPETA_PAQUETES):
	mkdir -p $(CARPETA_PAQUETES)
