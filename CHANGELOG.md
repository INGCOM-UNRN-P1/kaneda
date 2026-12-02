# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.
Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/);
versiones según [SemVer](https://semver.org/lang/es/).

## [2027-A.0] - 2026-12-02

### Agregado

- **seguridad**: catálogo exportable con CWE, kaneda explain y supresión en línea con motivo (QoL #577, #583) (`8b8e9b0`)

### Cambiado

- **security**: detectar las llamadas inseguras con una consulta de tree-sitter (ola R4) (`f97fc5b`)
- **cli**: tomar el contrato de línea de comandos y los textos en español de yutani (N-ECO-14) (`2021e78`)

### Corregido

- **security**: fijar tree-sitter <0.26, deduplicar por línea y declarar dueño único (N-KANEDA-01) (`e22eb04`)
- **cli**: un archivo que no existe es un error de uso (N-ECO-18) (`7154284`)
- **plugin**: informar a ripley la versión real de kaneda (`ca7b5eb`)

### Documentación

- **readme**: actualizar información de contacto (`5020641`)
- **readme**: códigos de salida y salida JSON en la referencia generada (N-ECO-09) (`ee1aefa`)
- **manual**: instalar desde git y no desde la ruta local del docente (N-ECO-21) (`2a4760d`)
- **readme**: referencia generada de requisitos por sistema y comandos (N-ECO-09) (`c1d2c92`)

### Mantenimiento

- **workflows**: actualizar actions a versiones con Node.js 24 (`688620f`)
- **deps**: actualizar pin de yutani a 6e42d7ab (`da8a222`)
- **deps**: apuntar yutani a INGCOM-UNRN (`cbe71fa`)
- **windows**: tope de 20 minutos para el job de Windows (`d669d48`)
- **mypy**: tipos del paquete sin errores y exigidos en el CI (`686d064`)
- **ruff**: exigir las reglas B (bugbear, sin B008) (`1733642`)
- **imports**: quitar los imports sin usar y exigirlo en el CI (ruff F401, N-ECO-08) (`f3394e5`)
- **deps**: sube yutani a cf49348 (problemas de YAML en español) y alinea fijaciones (`f696df5`)
- **deps**: subir yutani a 31f79c9 (taxonomía común de hallazgos) (`043649e`)
- **windows**: el job de Windows pasa a ser bloqueante (N-ECO-10) (`95a3c9d`)
- **deps**: subir yutani a 4b99a42 (N-ECO-14) (`3a2495d`)
- probar en Windows con MSYS2 UCRT64, por ahora como informativo (N-ECO-10) (`72d0389`)

## [0.2.0] - 2026-09-28

Primera versión con registro de cambios; lo anterior está en el historial de git.

### Agregado

- **cli**: cumplir el contrato de línea de comandos de LINEAMIENTOS §3.2 (N-ECO-04) (`a582881`)

### Documentación

- agregar el texto de la licencia GPL-3.0-or-later que declara pyproject (N-ECO-06) (`3bc8b47`)
- incorporar manual de uso integral y referencia tecnica (kaneda) (`ad2e1ee`)

### Mantenimiento

- **calidad**: verificar errores de Python y dependencias vulnerables (N-ECO-08, N-ECO-13) (`d1f348c`)
