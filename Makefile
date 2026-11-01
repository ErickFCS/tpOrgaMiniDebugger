# Nombre del ejecutable final
OBJETIVO = tracer

# Carpetas del proyecto
CARPETA_FUENTES = src
CARPETA_LIB = lib
CARPETA_OBJETOS = build

# Compilador y banderas
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -I$(CARPETA_LIB)

# Librerias del proyecto (sin extension)
LIBS = memoria breakpoints trazado

# Objetos de las librerias y del main
OBJS_LIB = $(addprefix $(CARPETA_OBJETOS)/,$(addsuffix .o,$(LIBS)))
OBJ_MAIN = $(CARPETA_OBJETOS)/main.o

.PHONY: all clean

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
