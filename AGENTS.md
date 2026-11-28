# Publicar en jonastrikex.com

## Cómo trabajar con Jonás

- **Prepará** significa mostrar el borrador completo en el chat, sin escribir archivos ni publicar.
- **Publicá** significa integrar únicamente las piezas aprobadas.
- **Tal cual** significa conservar la redacción de Jonás sin reescribirla.
- Conservá la voz y la profundidad técnica de las entradas de referencia del sitio.
- Para un par nuevo, leé completas las referencias antes de escribir. Para corregir un puntaje o un typo, consultá solo lo necesario.
- Para entregar Markdown copiable en el chat, usá una cerca externa de al menos cuatro backticks y más larga que cualquiera de las internas.
- Redactá contraseñas, claves privadas, flags, tokens y sus representaciones codificadas como `[REDACTED]`.
- Distinguí la evidencia observada del impacto descripto por el fabricante; si las notas no confirman un resultado, decilo en el texto y no lo completes.
- Las notas editoriales dirigidas a Jonás van fuera del artículo.

## Al recibir material

Partí de la versión actual de main. Identificá qué pidió Jonás (Research, Project, Cheatsheet, disclosure o PDF) y leé una entrada comparable. Usá las notas, capturas y enlaces entregados como fuente. Si falta un dato que cambia una conclusión, consultalo. Mantené el idioma de la sección salvo indicación de Jonás.

## Preparar la entrada

- Para las tres colecciones, creá Markdown en `src/content/{research,projects,cheatsheets}/`. Consultá `src/content.config.ts` para los campos, categorías y valores admitidos. Los disclosures se gestionan en `src/data/research.ts`. Para informes PDF consultá `src/data/reports.ts` y el archivo correspondiente en `public/REPORTS/`.
- En Research y Projects, el layout presenta el título y la descripción del frontmatter una sola vez. Elegí un título que identifique la técnica o el resultado sin afirmar más de lo que confirma la evidencia. Usá un slug descriptivo en minúsculas con guiones.
- Research empieza con `## The premise`. Para las partes principales usá `Part One`, `Part Two` y así sucesivamente. Cerrá con `## Detection and Defense` y `## Key Takeaways` (puntos numerados en negrita). El campo `type` sigue el formato `Kind · Topic`, por ejemplo `Concept · Windows Internals`. Elegí la categoría por separado.
- Un Project que documenta un assessment empieza con sus datos y sigue con Executive Summary (Business Impact e Immediate Actions), Scope and Methodology, Reconnaissance si aplica, Findings, Attack Chain, Recommendations Summary, Appendix y Takeaway. Agrupá todos los hallazgos antes de la síntesis. Documentá el alcance y la evidencia aportados.
- Cada hallazgo lleva una tabla de atributos (Severity, CVSS 4.0, Vector, CVE si existe, CWE, MITRE ATT&CK) y las secciones Description, Evidence, Impact y Remediation.
- Verificá la correspondencia entre versión, vector, puntaje y severidad CVSS. Si detectás una discrepancia, señalala antes de cambiar el texto.
- Cuando Jonás pida las dos piezas, el Project documenta el caso y Research desarrolla el concepto. Enlazá el Project desde la introducción, la síntesis del caso y el takeaway de Research. Enlazá Research desde el resumen ejecutivo y el apéndice del Project, y desde un hallazgo cuando aporte contexto; usá anclas al `Part` correspondiente.
- Compartí las capturas del par en `public/images/articles/<slug-del-project>/`. Usá nombres descriptivos con guiones y rutas Markdown que empiecen por `/images/articles/`. Colocá cada captura junto a la evidencia que ilustra y describila en el texto alternativo. Un artículo sin capturas es válido.

## Revisar y publicar

Cuando Jonás diga «publicá», escribí únicamente las piezas aprobadas. Prepará el cambio en una rama y revisá el diff. Para contenido del sitio, usá Node 22, instalá las dependencias del lockfile con `npm ci` y ejecutá `npm run build`. Comprobá que la página generada tenga el contenido completo, que los enlaces internos y las anclas lleguen a destino y que cada captura o asset referenciado exista con el mismo nombre y capitalización.

Si Jonás pidió una propuesta para revisión, dejá la rama preparada sin integrar. Cuando autorice el merge, integrá el cambio en main, seguí el despliegue de GitHub Pages y comprobá las URLs públicas y el contenido que realmente quedó publicado: título, enlaces cruzados, presencia en el índice y puntajes visibles. Un HTTP 200 por sí solo no confirma el contenido.

`draft: true` no impide que Astro genere la URL: las rutas de detalle no filtran por `draft`; solo los índices lo hacen. Un borrador puede ser accesible por URL sin aparecer en el índice.
