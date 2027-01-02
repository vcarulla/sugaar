<p align="center"><img src="assets/social.png" alt="SUGAAR" width="820"></p>

<h3 align="center">Sabé qué actualizar primero.</h3>

<p align="center"><i>Ekaitzaren aurretik</i> (euskera): antes de la tormenta.</p>

<p align="center">
<a href="https://github.com/vcarulla/sugaar/actions/workflows/ci.yml"><img src="https://github.com/vcarulla/sugaar/actions/workflows/ci.yml/badge.svg" alt="Pruebas"></a>
<a href="https://github.com/vcarulla/sugaar/releases"><img src="https://img.shields.io/github/v/release/vcarulla/sugaar?label=versi%C3%B3n&color=0A5A4F" alt="Última versión"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-AGPL--3.0-0A5A4F" alt="Licencia: AGPL-3.0"></a>
<img src="https://img.shields.io/badge/funciona%20en-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-0A5A4F" alt="Funciona en Windows, Linux y macOS">
</p>

<p align="center"><a href="README.md">English</a> · <b>Español</b></p>

<p align="center">
<a href="#instalar">Instalar</a> ·
<a href="#cómo-decide">Cómo decide</a> ·
<a href="#seguridad-y-privacidad">Seguridad y privacidad</a> ·
<a href="#límites">Límites</a> ·
<a href="docs/FAQ.es.md">Preguntas frecuentes</a>
</p>

Tus computadoras tienen miles de vulnerabilidades conocidas, y nadie puede corregirlas todas hoy. SUGAAR mira qué tenés
instalado, lo compara con las listas públicas y le pone a cada vulnerabilidad un **plazo que podés explicar**: 3 días, 14,
30, 60 o la próxima actualización.

Es un solo programa y no hay que instalar nada más. No usa la nube ni te pide abrir una cuenta, y tu inventario queda
cifrado en tu computadora. Tampoco usa inteligencia artificial: decide con [reglas fijas](#cómo-decide), que con los mismos
datos dan siempre el mismo resultado. Cómo se eligieron y qué tan bien funcionan está en el
[informe técnico](docs/paper/paper.pdf) (en inglés).

<p align="center"><img src="docs/img/es/demo.webp" alt="Del resumen a las vulnerabilidades que ya se explotan, una de ellas en detalle, y qué hacer en un equipo" width="820"></p>

<p align="center"><sub>Equipos inventados, datos públicos reales del 31 de diciembre de 2026: de 5914 vulnerabilidades conocidas, 60 necesitan atención en las próximas semanas.</sub></p>

## Qué hace

- **Encuentra lo que tenés.** Revisa la computadora donde corre. Un [agente chico](docs/GUIDE.md#connecting-hosts) informa desde las demás, y también podés
  usar un CSV o un buscador.
- **Dice qué va primero.** Combina explotación confirmada, probabilidad de explotación, gravedad y si se puede llegar al
  equipo desde internet.
- **Dice qué hacer.** A qué versión actualizar, qué parches faltan, qué hay que reiniciar y qué se quedó sin soporte.
- **Recuerda tus decisiones.** «No aplica» y «Riesgo aceptado» llevan un motivo y un vencimiento. Si la situación cambia, la
  decisión vuelve para que la revises.
- **Deja registro.** Quién cambió qué, y cómo evoluciona lo pendiente.

<table>
<tr>
<td width="50%"><img src="docs/img/es/vulnerabilities.webp" alt="Lista de vulnerabilidades, con lo más urgente primero"><br><sub>Todas las vulnerabilidades, con lo más urgente primero</sub></td>
<td width="50%"><img src="docs/img/es/host.webp" alt="Qué hacer en un equipo"><br><sub>Qué hacer en un equipo</sub></td>
</tr>
</table>

## Instalar

**1. Bajá** el archivo de tu sistema desde [Releases](https://github.com/vcarulla/sugaar/releases).

| Sistema | Archivo | Después |
|---|---|---|
| Windows | `sugaar-setup-<versión>-windows-amd64.exe` | Abrilo |
| macOS | `sugaar-<versión>-macos.dmg` | Arrastrá Sugaar a Aplicaciones, y [permitilo una vez](docs/FAQ.es.md#instalar-en-una-mac) |
| Linux | `sugaar-<versión>-linux-amd64.tar.gz` | Descomprimilo y corré `./sugaar install` |

**2. Abrí Sugaar.** Se abre en el navegador y te pide crear un usuario, que solo existe en tu computadora.

**3. Elegí qué vigilar.** Empezá por esta computadora: te muestra lo que encontró antes de guardarlo.

**4. Ponelo en español**, en **Sugaar settings** > Add-ons. Después elegilo en **User settings** > Language, si tu
navegador está en otro idioma.

La primera vez baja la base completa de NVD (unos 265 MB) y tarda unos minutos. Después, solo los cambios.

> [!NOTE]
> Los instaladores todavía no están firmados, así que Windows y macOS avisan que no conocen al autor. Podés comprobar que un
> archivo se armó acá, con este código: `gh attestation verify <archivo> --repo vcarulla/sugaar`. Cada versión trae además
> un `SHA256SUMS`.

<details>
<summary>Armarlo vos</summary>

Con la versión de [Go](https://go.dev) que dice `go.mod`, o una posterior:

```bash
git clone https://github.com/vcarulla/sugaar && cd sugaar
go run ./cmd/package -here     # lo arma para esta computadora y lo instala
go run ./cmd/package           # arma los instaladores de todos los sistemas, en dist/
```

</details>

## Cómo decide

Se aplica la primera regla que se cumple.

| Prioridad | Se llega desde internet, o no está confirmado | Interno | Plazo |
|---|---|---|---|
| **P1** | Ya se explota, y se puede automatizar o da control total. O un ataque completo con EPSS ≥ 10% | Ya se explota, con un ataque completo | 3 días |
| **P2** | Las demás que ya se explotan. O un ataque completo. O EPSS ≥ 10% | Las demás que ya se explotan | 14 días |
| **P3** | Se puede automatizar o da control total, con EPSS ≥ 1% | EPSS ≥ 10% | 30 días |
| **P4** | Se puede automatizar o da control total | Se puede automatizar. O da control total, con EPSS ≥ 1% | 60 días |
| **P5** | El resto | El resto | Próxima actualización |

Un *ataque completo* se puede automatizar **y** da control total. Después, la importancia que le des a cada equipo mueve el
resultado un escalón.

**¿Funciona?** Volvimos a cuatro fechas pasadas y miramos qué vulnerabilidades se explotaron después (142). Con la misma
cantidad de trabajo, esto es lo que cada método había puesto primero:

| Trabajo hecho | SUGAAR | Ordenar por EPSS | Ordenar por CVSS |
|---|---|---|---|
| 11,6% de las vulnerabilidades | 45% | **46%** | 31% |
| 18,0% | **58%** | 51% | 43% |

Le va mejor que a CVSS. **No** predice mejor que EPSS solo: al principio empatan, y la ventaja de después es chica y
dudosa. Lo que SUGAAR agrega es la exposición, el daño y un plazo con su motivo. Las reglas, y en qué se apartan de las de
CISA, están en [PRIORITIES.md](docs/PRIORITIES.md); la evaluación, en el [informe técnico](docs/paper/paper.pdf). Los dos
están en inglés.

## De dónde salen los datos

| Fuente | Qué aporta |
|---|---|
| [NVD](https://nvd.nist.gov) (NIST) | Vulnerabilidades, versiones afectadas y gravedad (CVSS) |
| [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CISA) | Lo que ya se está explotando |
| [EPSS](https://www.first.org/epss/) (FIRST) | Probabilidad de explotación en los próximos 30 días |
| Ubuntu, Debian y Microsoft | Qué parche corrige cada vulnerabilidad |
| [endoflife.date](https://endoflife.date) | Hasta cuándo tiene soporte cada versión |

Podés apagar cada una, usar una copia propia o sumar fuentes en CSV o CSAF 2.0. El proyecto no está vinculado con ninguna, y
ninguna lo respalda.

## Seguridad y privacidad

- **Tu inventario no sale.** Las listas se bajan enteras y se comparan en tu computadora. Los pedidos no dicen qué productos
  tenés; solo dejan ver qué versiones de Ubuntu hay, y si hay Debian o Windows.
- **Sin telemetría.** Nadie se entera de que lo usás. Una vez por día le pregunta a GitHub si hay una versión nueva, sin decir
  cuál tenés, y se puede apagar.
- **Cifrado en el disco**, con la clave en el llavero de tu sistema.
- **Solo para vos.** La página solo responde en tu propia computadora. Los agentes solo mandan, por otro puerto cifrado: no
  hay ninguna orden que obedezcan.

Qué protege, y qué **no**, está en [SECURITY.md](SECURITY.md) (en inglés). Ahí también dice cómo avisar en privado de una
vulnerabilidad.

## Límites

- Es una **primera versión** (0.x), que mantiene una sola persona. Todavía no la auditó nadie de afuera.
- Mira versiones, no configuración: algunas vulnerabilidades no te van a afectar. Para eso están las decisiones.
- Que no figure nada no quiere decir que sea seguro: nadie publica todo.
- Los parches del sistema solo se comparan en Ubuntu, Debian y Windows. En otros Linux lee los contenedores.
- Hay un solo rol: quien entra puede hacer todo.
- Si tenés que cumplir la directiva BOD 26-04 de CISA, usá sus plazos: los de Sugaar a veces son más largos.

## Hecho conversando con una IA

SUGAAR es *vibe coding*. [Victor Carulla](https://github.com/vcarulla) decidió qué tenía que hacer, lo probó y lo
cuestionó; [Claude](https://claude.com/product/claude-code), de Anthropic, escribió el código, las pruebas y los documentos.
La IA ayudó a hacer el programa, pero no forma parte de él: cuando lo usás, no hay ninguna.

Hay buenos motivos para desconfiar de eso en una herramienta de seguridad, así que no nos creas de palabra:

- [CHECKS.md](docs/CHECKS.md) dice qué se probó, cómo, qué falló y qué **no** se comprobó.
- Las pruebas corren en Windows, Linux y macOS con cada cambio, con datos hostiles y un navegador de verdad.
- El método se midió, y también se publican los resultados que no lo favorecen.

Si encontrás algo mal, [avisanos](CONTRIBUTING.md). Podés escribir en español.

## Más

[Preguntas frecuentes](docs/FAQ.es.md) · En inglés: [guía](docs/GUIDE.md) · [traducirlo](docs/TRANSLATING.md) ·
[escribir un complemento](docs/ADDONS.md) · [colaborar](CONTRIBUTING.md) · [cambios](CHANGELOG.md)

**El nombre.** Sugaar es una figura de la mitología vasca: una serpiente ligada a las tormentas, que cruza el cielo como una
hoz de fuego. También es *System for Unified Gathering and Analysis of Asset Risks*: Sistema Unificado de Gestión de Activos
y Análisis de Riesgos.

## Licencia

[AGPL-3.0](LICENSE). Podés usarlo, estudiarlo, cambiarlo y compartirlo. Si lo cambiás y dejás que otros lo usen, también por
una red, tenés que ofrecerles tu código. Las bibliotecas que incluye conservan [sus licencias](THIRD_PARTY.md).

El código es libre; el nombre, el logo y el paisaje no forman parte de esa licencia. Qué se puede hacer con ellos está en
[BRAND.md](BRAND.md) (en inglés).
