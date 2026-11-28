# Publicar en jonastrikex.com

## Al recibir material

Partí de la versión actual de main. Identificá qué pidió Jonás (Research, Project, Cheatsheet, disclosure o PDF) y leé una entrada comparable. Usá las notas, capturas y enlaces entregados como fuente. Si falta un dato que cambia una conclusión, consultalo. Mantené el idioma de la sección salvo indicación de Jonás.

## Preparar la entrada

- Para las tres colecciones, creá Markdown en `src/content/{research,projects,cheatsheets}/`. Consultá `src/content.config.ts` para los campos, categorías y valores admitidos. Los disclosures se gestionan en `src/data/research.ts`. Para informes PDF consultá `src/data/reports.ts` y el archivo correspondiente en `public/REPORTS/`.
- En Research y Projects, el layout presenta el título y la descripción del frontmatter una sola vez. Elegí un título que identifique la técnica o el resultado. Usá un slug descriptivo en minúsculas con guiones.
- Research empieza con `## The premise`. Para las partes principales usá `Part One`, `Part Two` y así sucesivamente. El campo `type` sigue el formato `Kind · Topic`, por ejemplo `Concept · Windows Internals`. Elegí la categoría por separado.
- Un Project que documenta un assessment empieza con sus datos y sigue con Executive Summary (Business Impact e Immediate Actions), Scope and Methodology, Reconnaissance si aplica, Findings, Attack Chain, Recommendations Summary, Appendix y Takeaway. Agrupá todos los hallazgos antes de la síntesis. Documentá el alcance y la evidencia aportados. Verificá los vectores y puntuaciones CVSS antes de incluirlos.
- Cuando Jonás pida las dos piezas, el Project documenta el caso y Research desarrolla el concepto. Enlazá el Project desde la introducción, la síntesis del caso y el takeaway de Research. Enlazá Research desde el resumen ejecutivo y el apéndice del Project, y desde un hallazgo cuando aporte contexto.
- Compartí las capturas del par en `public/images/articles/<slug-del-project>/`. Usá nombres descriptivos con guiones y rutas Markdown que empiecen por `/images/articles/`. Colocá cada captura junto a la evidencia que ilustra y describila en el texto alternativo.

## Revisar y publicar

Prepará el cambio en una rama y revisá el diff. Para contenido del sitio, usá Node 22, instalá las dependencias del lockfile con `npm ci` y ejecutá `npm run build`. Comprobá que la página generada tenga el contenido completo, que los enlaces internos lleguen a destino y que cada captura exista con el mismo nombre y capitalización.

Dejá una propuesta de cambio para revisión. Cuando Jonás pida publicar, integrá el cambio aprobado en main, seguí el despliegue de GitHub Pages y comprobá la URL final en jonastrikex.com.
