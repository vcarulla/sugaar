# Preguntas frecuentes

[Read this in English](FAQ.md)

Se completa con las dudas que van apareciendo al usar Sugaar.

## Empezar

**¿Qué es lo que aparece en la dirección después de `#signup=`?**
Un código de un solo uso para crear el primer usuario. Demuestra que quien abre la página es quien inició el
programa. El navegador no manda esa parte de la dirección a ningún servidor.

**¿Se puede volver a usar?**
No. Cuando el primer usuario está creado, el código deja de servir. Hay pruebas automáticas que lo comprueban.

**¿Qué mira Sugaar cuando revisa mi computadora?**
Nombres y versiones: del sistema, de los programas y, si hay, de Homebrew y Docker. No abre documentos ni
mira cómo se usa. Muestra lo que encontró antes de guardarlo, y nada de eso sale de la computadora.

**¿Hace falta instalar algo en la computadora donde corre Sugaar?**
No. Se revisa sola al abrir Sugaar y cada seis horas, como los demás, o cuando elijas en su ficha. El agente es para los demás equipos.

**¿Cómo lo instalo, y por qué la computadora me avisa?**
Con el instalador de tu sistema: deja Sugaar con su ícono, solo para vos y sin permisos de administrador. El aviso aparece porque
los instaladores todavía no están firmados, y Windows y macOS no conocen al autor.

<a id="instalar-en-una-mac"></a>**¿Cómo lo abro en una Mac la primera vez?**
macOS no lo deja arrancar hasta que lo permitas. Abrilo desde Aplicaciones, apretá **Listo** en el aviso, entrá en Configuración del
Sistema > Privacidad y seguridad > Seguridad y elegí abrirlo de todos modos, al lado de Sugaar. Es una sola vez: al actualizarlo
desde su propio aviso no lo vuelve a pedir. El archivo `LEER PRIMERO` que viene en el instalador tiene estos pasos, con un botón
que abre esa pantalla.

**Cerré la pestaña. ¿Sugaar sigue abierto?**
Sí: sigue actualizando las listas y recibiendo informes. Su ícono queda junto al reloj (en la barra de menús, en Mac): un clic
vuelve a abrir la página y el otro botón muestra el menú. Para cerrarlo del todo, usá Cerrar Sugaar en ese menú o en el que lleva
tu nombre. Windows puede guardar el ícono detrás de la flechita: arrastralo afuera para verlo siempre. Algunos escritorios de
Linux, como GNOME, necesitan una extensión para mostrarlo; Sugaar funciona igual sin él.

**¿Se puede abrir solo al prender la computadora?**
Sí, en Configuración de Sugaar, si está instalado. Se abre cuando iniciás sesión, sin mostrar el navegador.

**Si lo actualizo o lo desinstalo, ¿pierdo mis datos?**
No. El programa y los datos están en lugares distintos. Al desinstalarlo, te dice qué carpeta borrar si ya no los querés.

**¿Qué programas ve en Windows?**
Los de la lista «Aplicaciones instaladas» de Windows, que solo lee. Los reconoce por nombre y fabricante; el resto aparece aparte, sin evaluar.
Por ahora faltan las aplicaciones de la Microsoft Store, Microsoft 365, el Java de Oracle y los juegos.

**¿El agente ve lo que cada persona instaló solo para sí en Windows?**
Solo si se instala con `--user-programs`. Sin esa opción, un aviso en Equipos dice que no se revisan. Con ella, el instalador
le permite al servicio leer la lista de programas de cada persona que tenga la sesión abierta en ese momento: no sus archivos, y
sin volverlo administrador. Windows solo tiene esa lista a mano mientras la persona tiene la sesión abierta. Cuando no, queda lo
último que se vio, y un aviso lo dice. Para una cuenta creada después, volvé a instalar el agente. Si dos personas
tienen el mismo programa, aparece dos veces, sin decir de quién es cada uno. Al desinstalar se quita el permiso en
las cuentas con la sesión abierta; en las otras queda, para un servicio que ya no existe.

**¿Por qué no muestra las fallas viejas de Edge?**
El Edge anterior a la versión 79 era otro programa con el mismo nombre, y sus fallas figuran para «todas las versiones». Con el Edge actual
se dejan afuera; las que indican una versión se muestran siempre.

**¿Escanea la red o instala los parches?**
No, a propósito. Sugaar mira y te dice qué va primero; instalarlo queda en tus manos, con las herramientas que ya usás. Sus agentes
no reciben órdenes: solo se les puede pedir que informen. Quien tomara el control de Sugaar no podría entrar por ellos a tus
equipos. Si alguna de las dos cosas llega a existir, va a ser un complemento opcional, apagado hasta que lo agregues.

**¿Por qué no alcanza con una planilla con todos los equipos?**
Porque una planilla suelta con equipos y versiones es un mapa para quien quiera atacar. Sugaar puede
importarla, pero guarda los datos cifrados. Después de importarla, conviene borrar el archivo.

**¿Qué pasa si pierdo la clave de cifrado?**
Los datos no se pueden recuperar. `sugaar key show` da una copia para guardar fuera de la computadora.

## Agentes

**¿Necesito un agente en cada equipo?**
Sí, en cada uno que quieras que informe solo. Cada máquina virtual cuenta como un equipo. Lo demás se carga a mano
o desde una planilla.

**¿Tengo que instalar el Sugaar entero en cada equipo?**
No. El agente es otro programa, `sugaar-agent`, de 3 a 9 MB según el sistema: no tiene la página, ni las listas, ni la base de datos. Al crear un
código, su ventana muestra cómo bajarlo e instalarlo en Linux, macOS y Windows. Los pasos están también en la
[guía](GUIDE.md#connecting-hosts), en inglés.

**¿Qué pasa si el código vence sin usarse?**
Dura 10 minutos. Mientras su ventana está abierta hay una cuenta atrás y, al terminar, aparece otro solo, durante una hora
como máximo; el anterior deja de servir. Si cerrás la ventana, el equipo queda en la lista con «El código venció», para crear
otro o quitarlo.
Una vez conectado, el código no hace falta: el vencimiento no lo desconecta.

**¿Cómo se comunican?**
Siempre llama el agente; Sugaar nunca entra al equipo. Manda nombres y versiones, y Sugaar solo responde si lo
recibió o por qué no, y cuándo mandar los próximos: es lo único que se le puede decir. Solo se aceptan conexiones
desde redes privadas.

**¿Va cifrado?**
Sí, con TLS 1.3. Además, cada punta comprueba quién es la otra: el agente solo le habla al Sugaar que creó el
código, y Sugaar solo acepta a los equipos conectados.

**¿Por qué dice que un equipo busca otro Sugaar?**
Su agente se instaló con el código de otro Sugaar, o de este mismo antes de volver a instalarlo, así que se niega a informar.
Es la protección para que nadie ocupe el lugar de tu Sugaar en la misma dirección. No mandó datos. Reinstalá el agente con un
código nuevo. Se muestra solo la dirección, porque no está comprobado qué equipo es. El aviso se va cuando el equipo se
conecta, o tres horas después de su último intento.

**¿Se renuevan las claves?**
Sí, solas. Las que cifran los datos son nuevas en cada conexión. La identidad de cada equipo y la de Sugaar cambian
cada 90 días, y queda anotado en Registro. Ninguna punta descarta la vieja hasta ver que la otra ya usa la nueva, así
que un corte en el medio no desconecta a nadie. Para cambiar la de un equipo ya mismo: «Nuevo código» y reinstalar.

**¿Y si un equipo estuvo apagado mucho tiempo?**
La identidad anterior de Sugaar se guarda hasta que todos se pasen, o hasta que toque la renovación siguiente. Un
equipo que falta durante todo ese período puede necesitar un código nuevo.

**¿Y si restauro una copia vieja de la base?**
Los equipos que renovaron su identidad después de esa copia no van a ser reconocidos: hay que darles un código nuevo.

**El código es público. ¿Alguien puede armar un agente falso?**
Puede armarlo, pero no conectarlo: la protección está en las claves, no en que el código sea secreto. Necesita un
código de alta sin usar o la clave privada de un equipo ya conectado, y para leerla hay que ser administrador ahí.

**¿Y si toman el control de un equipo conectado?**
Pueden mentir sobre ese equipo, por ejemplo diciendo que está al día. Si mienten con cuidado, no se nota. No pueden
tocar los datos de otros equipos, leer los de Sugaar ni darle órdenes a nadie. Ante la duda, desconectá el equipo.

**¿Qué hace «Pausar los informes»?**
Cierra el puerto por donde informan todos los equipos. Los agentes siguen instalados y los datos quedan como estaban;
al reabrirlo vuelven solos, sin otro código. Para sacar un solo equipo está «Desconectar».

**¿Por qué dice «Ubuntu Pro»?**
Ubuntu corrige gratis sus paquetes principales. Para muchos otros, el parche solo se entrega con esa suscripción,
y `apt upgrade` no los corrige. Las opciones son activarla, quitar el paquete si no se usa o aceptar el riesgo.

**¿Por qué hay datos en gris que no puedo cambiar?**
Porque los lee Sugaar del equipo y la próxima lectura pisaría lo que escribas. Sí se pueden cambiar la exposición y la
nota y, si reconoció mal un programa, cuál es. Al desconectar el equipo, todo vuelve a ser editable.

**¿Qué es «Para revisar»?**
Cosas fuera de lo común en lo que informa un equipo: usa una identidad ya reemplazada, llega desde otra dirección,
cambió de sistema, le desaparecieron muchos programas o tiene versiones más viejas que antes. Casi siempre tiene
explicación, y cada aviso dice cuál suele ser. Que no haya avisos no garantiza que el equipo diga la verdad.

**¿Cada cuánto informa?**
Al arrancar y cada seis o siete horas, con algo de azar para que no informen todos juntos. Se puede cambiar para todos en
Configuración de Sugaar, y para uno solo en su ficha: desde cada 15 minutos hasta una vez por día. Si no llega a Sugaar,
prueba al minuto y va espaciando los intentos hasta uno por hora.

**¿Un equipo importante tiene que informar más seguido?**
Solo si cambia mucho. Informar más seguido muestra antes lo que cambió en el equipo: un parche, un programa nuevo. Las
vulnerabilidades nuevas no dependen de eso, porque se comparan con el último informe apenas se actualizan las listas. A un
equipo que importa más, ponele importancia alta.

**¿Cómo pido un informe ahora?**
Con «Pedir informe», en Equipos. Sugaar nunca entra al equipo: su agente pregunta cada cinco minutos si alguien quiere uno,
así que puede tardar hasta eso. Si el botón no está, el agente es de una versión anterior y hay que actualizarlo.

**¿Cómo sé que algo se remedió?**
Aparece en «Remediadas», en la ficha del equipo, con las dos versiones y la fecha, y en Cambios para todos juntos. Sugaar
compara el equipo justo antes y justo después de cada informe, con las mismas listas. Por eso no cuentan como remediadas una
decisión, un cambio en las listas públicas ni desconectar el equipo.

**¿Por qué dice «A confirmar» o «Volvió a aparecer»?**
«A confirmar»: el equipo pasó a otra versión de su sistema, y todavía no se bajó la lista de parches. «Volvió a aparecer»:
estaba remediada, pero afecta de nuevo al equipo, por ejemplo porque se restauró una versión vieja.

**¿Qué quiere decir «Reiniciar» en Pendiente?**
Que el equipo ya instaló una actualización, pero sigue usando la versión anterior hasta que se reinicie. Sugaar solo
avisa: no reinicia nada.

## Productos

**¿De dónde sale la lista de productos?**
De las propias fallas publicadas: todo producto que figura en alguna se puede elegir. Se actualiza sola.

**¿Cada cuánto se actualiza?**
Las fallas y las que ya se explotan, cada 2 horas mientras Sugaar esté abierto. La probabilidad de
explotación y los parches, una vez por día. El fin de soporte, una vez por semana. Al abrirlo, primero se
pone al día.

**¿Puedo elegir cuándo se actualiza?**
Sí, en Configuración de Sugaar (en el menú con tu nombre): automático, cada cierta cantidad de horas, algunos días de la semana, cada
cierta cantidad de días, o solo cuando lo pidas. La revisión de esta computadora se elige aparte. Si elegís «solo cuando yo
lo pida», las fallas nuevas no aparecen hasta que lo hagas.

**¿Y si a la hora que elegí Sugaar está cerrado?**
Lo hace una vez cuando lo abrís, aunque se haya salteado varias. Si no hay internet, sigue probando cada 15 minutos.

**Mi producto no está. ¿Qué hago?**
Se escribe igual y se elige «Agregar a mano». Queda «Sin evaluar». Si más adelante aparece en las listas con
el mismo nombre, Sugaar ofrece vincularlo. También se puede sumar una fuente propia que hable de él.

**¿Por qué dice «Sin evaluar» y no 0?**
Porque no es lo mismo. Cero quiere decir que se buscó y no se encontró nada. «Sin evaluar», que falta la
versión o que ninguna lista conoce el producto.

**¿Cero fallas quiere decir que es seguro?**
No. Quiere decir que no hay fallas publicadas para esa versión en las fuentes que se usan.

**¿Qué quiere decir «Verificado»?**
Que revisamos cómo figura ese producto en cada fuente. En los demás, el resultado depende de cómo los
cargó NVD.

**¿Qué pasa si no sé si un equipo se ve desde internet?**
Se elige «No estoy seguro» y se trata como si se viera: es preferible revisar de más.

**¿Por qué algunos programas de mi Mac no figuran?**
Porque nadie publicó fallas con ese nombre, o porque no es seguro que sea el mismo programa: tienen que
coincidir el nombre y el fabricante. Preferimos decir que no lo conocemos a mostrar fallas de otro. Si hace
falta, se puede cargar a mano.

**Un programa quedó asociado a otro producto. ¿Se puede corregir?**
Sí, en Inventario → Editar. La corrección se respeta en las lecturas siguientes.

**¿Se muestran fallas que son solo de Windows en una Mac?**
No, si la lista lo aclara. Cuando no dice en qué sistema vale una falla, se muestra igual.

**¿Qué versiones acepta?**
Cualquiera que tenga un número: `2.4.62`, `X14.3`, `15.2(7)E3`, `RELEASE.2024-10-13`. Si no se conoce, `?`: queda sin
evaluar. Cuando la lista pública da el límite con una fecha o un código que no se puede comparar con tu versión, la
falla aparece como «probable» en vez de ocultarse.

**¿Y si en la planilla pongo un nombre de uso común, como «apache» o «postgres»?**
Los más comunes se reconocen. Los demás se buscan por nombre exacto en las listas y, si no coinciden, la vista previa avisa
que quedan sin evaluar. Después se pueden vincular desde Inventario: conviene mirar el fabricante antes de aceptar.

**¿Por qué dice que la versión no se parece a ninguna publicada?**
Tiene letras que ninguna falla de ese producto usa, así que lo más probable es que esté mal escrita. Queda sin evaluar:
mostrar 0 fallas daría una tranquilidad falsa.

**¿Para qué sirve el ambiente?**
Para separar hogar, producción, homologación, pruebas o lo que uses. Se elige al sumar el equipo o después, en sus datos,
y lo heredan sus productos y fallas; un producto puede tener otro. En Vulnerabilidades se puede filtrar por ambiente. No
cambia las prioridades: para eso está la importancia del equipo.

**¿Por qué dice «Sin soporte» y «Pasar a» otra versión?**
Cada programa publica parches para algunas ramas durante un tiempo. Cuando una rama vence, su última versión sigue
teniendo las fallas que aparecen después. Sugaar sugiere la rama con soporte más cercana, que suele ser el cambio más
chico. Antes de cambiar de rama conviene leer las notas del fabricante y tener un respaldo.

## Configuración

**¿Qué es un complemento?**
Algo opcional, como los avisos por Telegram o correo, o un idioma. Vienen con el programa, apagados: se agregan o se quitan
con un clic en Configuración de Sugaar > Complementos, sin reiniciar. Para agregar uno no se baja nada. Al quitarlo se borra
todo lo que guardó. Cualquiera puede escribir otro: [ADDONS.md](ADDONS.md) (en inglés).

**¿Puedo elegir claro u oscuro, o sacar el paisaje?**
Sí, en Configuración de usuario > Aspecto. De entrada sigue al sistema. Si el sistema pide más contraste, el paisaje no se
muestra.

**¿Por qué no veo «Actualizar las listas públicas» o «Revisar esta computadora»?**
Porque no tienen sobre qué actuar: están apagadas todas las listas públicas, o esta computadora no está entre tus equipos.
Vuelven cuando prendés una lista en Fuentes o agregás esta computadora en Equipos.

**¿Quién ve los cambios que hago en la configuración?**
El idioma, la contraseña y cuánto mostrar son solo tuyos. Lo demás vale para toda la instalación y queda en el registro.

**Si elijo ver 5, ¿pierdo los demás?**
No. Hay un botón para ver más, o páginas. Los números y las exportaciones siempre cuentan todo.

**¿Qué pasa con los equipos si cambio el nombre de un ambiente o lo quito?**
Cambiar el nombre lo cambia en todos sus equipos y productos. Si el que quitás está en uso, elegís qué poner en su lugar.

**¿Puedo cambiar cómo se calcula la prioridad?**
No. Los límites salen de un método público que se midió; cambiarlos haría que esa medición no valga.

**¿Cuántos equipos aguanta?**
Se probó con 5.000 productos en 200 equipos y más de 600.000 vulnerabilidades: las listas abren enseguida y guardar un cambio
tarda entre dos y tres segundos. Con ese tamaño usa cerca de 1 GB de memoria; en un hogar, mucho menos.

**¿Por qué no puedo elegir más de 2.000 vulnerabilidades a la vez?**
Para que nadie decida sobre miles por error. Achicá el filtro y hacelo por partes.

## Prioridades

**¿Cómo se decide qué falla es más importante?**
Con reglas fijas. Parten de la tabla que CISA, la agencia de ciberseguridad de EE. UU., publicó en junio de 2026, y
suman EPSS. Se hacen cuatro preguntas sobre la falla y una sobre el equipo:

1. ¿Ya se está explotando?
2. ¿El ataque se puede automatizar?
3. ¿Da control total del equipo o del programa?
4. ¿Qué probabilidad hay de que la exploten en los próximos 30 días (EPSS)?
5. ¿El equipo se ve desde internet?

| Prioridad | En general | Plazo sugerido |
|---|---|---|
| P1 | Ya se explota y el riesgo es alto, o está todo dado para que pase | 3 días |
| P2 | El resto de lo que ya se explota, o un ataque fácil y grave desde internet | 14 días |
| P3 | Es probable que se explote | 30 días |
| P4 | Se puede automatizar o da control total, pero es poco probable | 60 días |
| P5 | El resto | Próxima actualización |

La importancia que le des al equipo sube o baja un escalón. Lo que ya se explota nunca baja. La tabla exacta, cómo se
midió y en qué se aparta de CISA están en [PRIORITIES.md](PRIORITIES.md) (en inglés).

**¿Cómo me entero de que hay una versión nueva?**
Sugaar te avisa arriba del resumen. De entrada, solo de los cambios grandes y los arreglos de seguridad; en Configuración de Sugaar >
Versiones nuevas de Sugaar podés elegir todas, o ninguna. Para saberlo, una vez por día le pide a GitHub la
lista de versiones publicadas. El pedido no dice nada de vos ni qué versión tenés, aunque GitHub ve tu dirección de internet, como
cualquier sitio. Con «No avisarme nunca», o si las listas públicas solo se actualizan cuando lo pedís, no pregunta.

**¿Cómo actualizo Sugaar?**
Si lo instalaste con uno de los instaladores publicados, apretá **Actualizar** en el aviso y después **Reiniciar ahora**. Baja el
instalador de GitHub, comprueba que sea el publicado y lo pone en lugar del tuyo. Tus datos no se tocan, pero puede que la versión
anterior ya no los abra. Si lo armaste desde el código, o no se puede reemplazar, el aviso te lleva a GitHub. Nunca se instala
nada sin pedírtelo. Los agentes de los demás equipos se actualizan en cada uno.

**¿Usa inteligencia artificial?**
No. Decide con reglas fijas: con los mismos datos da siempre el mismo resultado, y cada prioridad dice su motivo. No consulta a
ningún chatbot ni le manda tus datos a una IA. Uno de los datos públicos que lee, EPSS, sí sale de un modelo de aprendizaje
automático, que hace FIRST. El programa se escribió con ayuda de una IA, pero no la lleva adentro.

**¿Es el mejor método que existe?**
Nadie puede asegurar eso. Lo comparamos con otros sobre 142 fallas que se empezaron a explotar entre julio de 2025 y
diciembre de 2026. Revisando el 12 % de las fallas, encontró el 45 % de esas. Ordenando por CVSS, con el mismo
trabajo, el 31 %. Ordenando solo por EPSS, el 46 %: no predice mejor que EPSS, pero además tiene en cuenta si el equipo
está expuesto y cuánto daño puede hacer la falla. Son pocos casos y ninguna regla acierta siempre. Hay un
[informe técnico en inglés](paper/paper.pdf) con el detalle.

**¿Por qué una falla con prueba pública de ataque no sube de prioridad?**
Porque al medirlo no ayudó a anticipar cuáles se iban a explotar. Se muestra igual, como dato.

**¿Qué quiere decir «Buscá rastros de una intrusión»?**
Que esa falla ya se explota y da control total. Corregirla cierra la puerta, pero no saca a quien ya haya entrado.

**¿Por qué no se ordena solo por gravedad (CVSS)?**
Porque el CVSS dice cuánto daño puede hacer una falla, no si alguien la usa. Primero va lo que ya se explota,
después lo que es probable que se explote y recién entonces la gravedad.

**¿Por qué aparece una falla de hace diez años en un programa actualizado?**
Porque NVD anotó «todas las versiones» y nunca dijo cuál la corrige. Lo más probable es que ya esté resuelta.
En los programas que Sugaar lee en una Mac, si tiene más de cinco años y no se está explotando, va a P5.

## Decisiones

**¿Qué hago con una falla que no me afecta?**
Registrar una decisión, con el motivo. Hay tres: «No aplica» (no te afecta), «Mitigado» (te afecta, pero ya lo
protegiste de otra forma) y «Riesgo aceptado» (te afecta y convivís con eso). La falla sale de los pendientes.

**¿Vuelve a aparecer?**
Sí, si cambia algo que no se sabía al decidir: vence la decisión, la falla se empieza a explotar o el equipo queda
expuesto a internet. Aparece como «Reabierta», con el porqué y el motivo anterior, para confirmarla o cambiarla.

**¿Por qué «Mitigado» y «Riesgo aceptado» piden vencimiento?**
Porque una protección puede dejar de estar y un riesgo que hoy se acepta puede no aceptarse mañana. Se proponen
seis meses y se puede cambiar. En «No aplica» es opcional.

**¿Qué fechas acepta?**
| Campo | Desde | Hasta |
|---|---|---|
| Versión comprobada | Hace 10 años | Hoy |
| Fecha de la decisión | Hace 10 años, y no antes que la falla | Hoy |
| Vencimiento, si está mitigada o aceptada | Mañana | Dentro de un año |
| Vencimiento, si no aplica | Mañana | Dentro de cinco años |

Lo que se cargó antes con otra fecha queda como está mientras no la cambies.

**¿Vale para todos mis equipos?**
No: vale para esa falla en ese equipo. Si querés que valga en todos, elegí «Todos los equipos».

**¿Y si publican otra falla del mismo programa?**
Aparece igual: cada decisión es para una sola falla.

**Ya actualicé el programa. ¿Tengo que marcar algo?**
No. Cuando Sugaar vuelve a leer el equipo y ve la versión nueva, la falla desaparece sola. Si el equipo se cargó
a mano, hay que cambiar la versión en Inventario.

## Fuentes

**¿Cómo sé que las fuentes son buenas?**
Casi todas son la fuente original: CISA y NIST (gobierno de EE. UU.), Ubuntu, Debian y Microsoft. EPSS, de
FIRST y Empirical Security, es una estimación y no un hecho. endoflife.date la mantienen voluntarios: se usa
para el fin de soporte y para mostrar mejor los nombres. Oficial no quiere decir sin errores.

**¿Cómo sé que no las manipularon al bajar?**
Certeza total no hay. Sugaar lo hace más difícil y ayuda a que se note:

- Solo baja cifrado (`https`) y no sigue a ningún sitio distinto del elegido.
- Rechaza listas incompletas y compara los archivos de NVD con su suma de control. La suma está en el mismo
  sitio: detecta un archivo dañado, no a alguien que haya entrado en NVD.
- Si una lista cambia de golpe, conserva la anterior y pide que alguien la revise.
- Avisa si las fuentes se contradicen o si una dejó de traer novedades.
- Anota cada archivo nuevo con su dirección y su huella SHA-256, para poder compararlo con otra copia.

No detecta cambios chicos y graduales en el sitio original. Tampoco un antivirus o proxy que inspeccione
el tráfico y tenga un certificado instalado en la computadora.

**¿Por qué dice que una fuente está «Frenada»?**
Porque la lista nueva se apartaba demasiado de la anterior; por ejemplo, desaparecían muchas fallas. Puede
ser un error, una manipulación o un cambio real. Se siguen usando los datos anteriores hasta que alguien
lo acepte en Fuentes o el sitio lo corrija.

**¿Puedo elegir qué fuentes usar?**
Sí, en Fuentes → Configurar. Al apagar una, sus datos se borran y un aviso queda a la vista en todas las
pantallas, porque el resultado es menos completo.

**¿Qué pasa si lo abro por primera vez sin internet?**
Abre igual: se puede crear el usuario, revisar la computadora y cargar equipos. Pero no hay con qué comparar,
así que no muestra resultados y lo dice. Prueba de nuevo cada 15 minutos mientras está abierto; cuando logra
bajar las listas, reconoce solo los programas que faltaban.

**¿Y si ya tiene las listas pero no hay internet?**
Funciona con lo último que bajó, y avisa. Lo que se publicó después no aparece hasta que vuelva la conexión.

**¿Qué pasa si la descarga se corta por la mitad?**
Retoma donde quedó, tanto si se cae internet como si se cierra el programa. La lista grande viene separada por
año: los años ya guardados no se bajan de nuevo, y el que estaba a medias se descarta y se baja otra vez.
Mientras no termine la primera descarga, avisa que los datos están incompletos.

**¿Funciona en una red sin internet?**
Cada fuente puede bajarse de una copia interna, por `https`, con los mismos nombres de archivo. Hay que
confiar en esa copia: quien la controla decide qué se ve.

**¿Puedo agregar mis propias fuentes?**
Sí, desde un archivo o una dirección, como planilla CSV, lista JSON o CSAF 2.0, que usan muchos
fabricantes. Por ahora solo se aceptan avisos con número de CVE, y cada dirección es un único archivo.

**¿Una fuente mía puede tapar una falla?**
No. Solo puede agregar fallas o subir su prioridad. Cada resultado dice de qué fuente salió.

**¿Hay una fuente para macOS?**
Sus fallas salen de NVD, y el fin de soporte, de endoflife.date. Apple publica sus avisos como páginas para leer, no como una
lista para programas.

**¿Qué formatos acepta una fuente propia?**
Planilla CSV, lista JSON con los mismos campos y CSAF 2.0. Si algo está mal escrito no se usa nada del archivo, se dice en
qué línea, y al reemplazar uno anterior queda el que estaba.

**¿Sugaar avisa si una fuente propia parece rara?**
Sí. Antes de guardarla mide qué cambiaría en tus equipos y pregunta si agrega 50 fallas o más, si sube 10 o más a P1 o P2, si
reabre 5 o más decisiones, si más de la mitad de sus avisos desaparece o cambia de versiones, si nombra sobre todo fallas que NVD no conoce o si trae años
que no llegaron. Vos decidís si usarla igual, y queda en el registro. Las que se revisan solas una vez por día se frenan ante un
cambio brusco y siguen con los datos anteriores hasta que lo aceptes. Lo que está mal escrito o pasa los topes no se puede
aceptar.

**¿Y si se corta internet, o el archivo desaparece, mientras la cargo?**
No se guarda nada, o queda la versión anterior. Si el sitio no informa cuánto pesa el archivo, no se usa: un corte se vería
igual que una descarga completa.

**¿Tengo que actualizar los datos a mano?**
No. Mientras Sugaar está abierto, los actualiza solo. Arriba a la derecha se ve de cuándo son; al tocar la fecha se llega a
Fuentes, donde se puede pedir una revisión en el momento.

## Seguridad

**¿Qué pasa si alguien escribe código en un campo?**
Nada: se guarda y se muestra como texto. Vale para todos los campos, los archivos que se importan y lo que informan los
equipos. Además, la página solo puede ejecutar el código propio de Sugaar, y a la base los datos le llegan siempre separados
de las órdenes.

**¿Los campos tienen un largo máximo?**
Todos. La página avisa al llegar al máximo, y el programa lo vuelve a controlar por su cuenta, porque a la página se la puede
esquivar.

| Campo | Máximo de letras |
|---|---|
| Motivo de una decisión, nota de un equipo | 500 |
| Nota de un producto | 250 |
| Versión, equipo, responsable | 100 |
| Ambiente, nombre de una fuente | 60 |

**¿Por qué cambió un texto que pegué?**
Se juntan los espacios y se sacan los caracteres que no se ven. Algunos dan vuelta el texto o hacen que dos nombres distintos
parezcan iguales.

**¿Puedo guardar contraseñas en las notas o en los motivos?**
No conviene. Van cifrados en el disco, pero los lee cualquiera que entre a Sugaar y quedan en los respaldos. El motivo puede
quedar también en el registro.

**Si exporto una planilla, ¿puede traer una fórmula peligrosa?**
No: lo que empieza como una fórmula sale marcado como texto.

**¿Y si cargo como fuente un archivo malicioso?**
El archivo solo se lee: nada de lo que trae se ejecuta, ni en el programa ni en la página, y tiene topes de tamaño, de avisos
y de rangos. Lo que sí puede hacer es mentir: inventar fallas o decir que una ya se explota, y así hacerte perder tiempo o
reabrir decisiones. No puede ocultar ni bajar lo que dicen las demás. Cada falla muestra qué fuente la informa. Al quitar la
fuente se va todo lo que agregó, y las decisiones que había reabierto vuelven a valer.

**¿Cuánto ocupa? ¿Crece sin fin?**
Las listas públicas ocupan unos 400 MB y se reemplazan, así que crecen de a poco, a medida que se publican fallas. Lo propio
suele ocupar menos de 1 MB. El detalle diario de fallas se guarda un mes y después queda solo el resumen. El registro de
acciones no se borra nunca: es lo que permite saber quién hizo qué.

**¿Dónde se guarda el registro? ¿Cómo lo entrego en una auditoría?**
Está completo y cifrado en la base de Sugaar (`sugaar.db`); la página muestra las últimas 300 acciones. Con «Exportar para
una auditoría» se baja entero o entre dos fechas, como planilla o JSON. Ese archivo ya no va cifrado. La exportación también
queda anotada.

**¿Se puede alterar el registro?**
Desde Sugaar no: no hay forma de editarlo ni borrarlo. Quien tenga la clave de la base podría hacerlo por afuera. Cada acción
lleva un número correlativo y, al exportar, Sugaar avisa si falta alguno; un texto cambiado, en cambio, no se nota.

**¿Y si una lista oficial trae un número o una fecha imposible?**
Un EPSS fuera de 0 a 100 % hace que no se use esa lista y quede la anterior. Un CVSS fuera de 0 a 10 se ignora. Una fecha que
no existe en KEV no borra la falla: sigue como explotada, con fecha desconocida.

## Idiomas

**¿En qué idiomas está Sugaar?**
En inglés, que es el de base. El español y el euskera también vienen con el programa y se agregan con un clic en Configuración de Sugaar >
Complementos. Cada usuario elige el suyo en Configuración de usuario, o «El mismo del
navegador».

**¿Puedo agregar otro idioma?**
Sí, en Configuración de Sugaar > Complementos > Otro idioma. Se baja la plantilla, que es un archivo JSON con todos los textos en inglés, se escriben las
traducciones y se sube. Lo que falte se ve en inglés. El formato está en [TRANSLATING.md](TRANSLATING.md) (en inglés).

**¿Por qué rechazó mi archivo de idioma?**
Porque algún texto tiene mal los `{huecos}`, donde van los datos, o un formato que no está en el original. Sugaar dice cuál y
por qué.

**¿Un archivo de idioma puede traer código peligroso?**
No: solo tiene textos y nada de lo que trae se ejecuta.

**¿Y en la terminal?**
Los comandos usan el idioma del sistema, o el que se pida con `--lang`. Ahí solo están los idiomas incluidos: inglés, español y euskera.

## Privacidad

**¿Alguien se entera de qué productos uso?**
No por las listas públicas: se bajan enteras y se comparan en la computadora. Los sitios ven la dirección
de internet desde la que se baja, y pueden deducir qué versiones de Ubuntu hay, y si hay Debian o Windows.
Una fuente propia con dirección recibe un pedido por día.
