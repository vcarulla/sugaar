# Translating Sugaar

A language is one JSON file, in UTF-8. The easiest way to start is to download the template in **Sugaar settings** >
Add-ons > **Another language**: it has every English text, ready to fill in. When you finish, upload it in the same place.

```json
{
  "code": "fr",
  "name": "Français",
  "version": "0.1.3",
  "messages": {
    "Close": "Fermer",
    "{n} row|{n} rows": { "one": "{n} ligne", "other": "{n} lignes" }
  }
}
```

- `code`: the language, and the region if it matters: `fr`, `pt-BR`.
- `name`: how the language is called in that language, up to 60 characters.
- `version`: the version of Sugaar whose texts it was made with. It comes in the template and in every file you download, and
  Sugaar shows it next to how many texts are missing. It can be left out.
- `messages`: for each English text, its translation. **Do not change the English side**: it is how Sugaar finds the text.

## Rules

- **Holes**: what is in braces, such as `{n}` or `{host}`, is replaced with data. Keep the same holes with the same names.
  They can go in any order.
- **Formatting**: `<b>`, `<i>`, `<code>` and `<br>` must stay as in the original, no more and no less. No other tag is
  accepted.
- **Empty or missing**: the text is shown in English, so a file can be uploaded half done.
- **Texts Sugaar does not know**, for example from another version, are ignored.

If something breaks these rules, the whole file is rejected, and Sugaar lists the first problems. A file can be up to 2 MB.
It is only read as text: it cannot run code.

## Bringing one up to date

English is always complete, and says up to which version. In **Another language**, download yours: it keeps what was
translated, adds the texts that are new, still empty, and says the current version. Download English too if you want to see
every text with its own. Fill in the empty ones and add the file again.

## Plurals

An English text with a bar has two forms: `"English singular|English plural"`. The number is `{n}`. Its translation is an
object with the forms your language uses, named as in
[Unicode CLDR](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html): `zero`, `one`, `two`,
`few`, `many` and `other`. For example, English and German use `one` and `other`; Polish also uses `few` and `many`.

- `other` is required. The rest are used if they are there; if not, `other` is.
- Only in forms other than `other` can `{n}` be left out, to write it in words: "a row".
- If your language does not change with the number, a plain text is enough instead of the object.

## Built-in languages

They live in `internal/i18n/locales/<code>.json`, with this same format, and are part of the program. Except for English, someone has to add them in
Sugaar settings > Add-ons before the page offers them. English has no
translations: `en.json` is the list of all the texts, with its version. A test checks that Spanish is
complete, so a new text in the code also needs it. The others, such as Basque, can be behind for a while: what is missing is
shown in English, and the settings say how much. The version is in `internal/version/program.go`.

To propose a new built-in language, add its file to that folder and run `go test ./...`. The command line only has these
languages, and only tells `one` from `other`: a language with more forms also needs a change in `internal/i18n/i18n.go`.
