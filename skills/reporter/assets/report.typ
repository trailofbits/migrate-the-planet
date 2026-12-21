// Letter paper and point measurements from the approved Google Docs report.
#let report = json(bytes(sys.inputs.report))
#let rule = 1pt + rgb("#e7edf4")
#let heading-rule = 1pt + rgb("#a6b2bd")
#let red = rgb("#ad182b")
#let body-font = ("Open Sans", "Rubik", "Roboto Mono")
#let display-font = ("Rubik", "Open Sans")
#let mono = ("Roboto Mono", "Open Sans")

#set document(title: "Post-Quantum Migration Inventory and Assessment")
#set text(font: body-font, size: 11pt, fill: black, hyphenate: false, fallback: false,
          top-edge: 0.9em, bottom-edge: -0.17em)
#set par(justify: false, leading: 3.21pt, spacing: 0pt)
#set block(spacing: 0pt)
#set page(paper: "us-letter", margin: (x: 72pt, top: 72pt, bottom: 80pt),
  foreground: context {
    let n = counter(page).get().first() - 1
    if n > 0 {
      set text(size: 9pt, fill: rgb("#576675"), top-edge: 1em, bottom-edge: 0pt)
      place(top + left, dx: 72pt, dy: 715.5pt, line(length: 468pt, stroke: rule))
      place(top + center, dy: 730.65pt, str(n))
      place(top + right, dx: -72pt, dy: 730.65pt, [Migrate the Planet])
      place(top + right, dx: -72pt, dy: 742.91pt, [Inventory and Assessment])
    }
  })
#show heading: it => it.body

#let fixed(baseline, size, body, font: body-font, weight: "regular", style: "normal", fill: black) = {
  place(top + left, dy: baseline - 72pt - size, text(font: font, size: size, weight: weight,
        style: style, fill: fill, top-edge: 1em, bottom-edge: 0pt, body))
}
#fixed(137.82pt, 26pt, [Post-Quantum Migration Inventory], font: display-font, weight: "semibold")
#fixed(176.33pt, 26pt, [and Assessment], font: display-font, weight: "semibold")
#fixed(207.56pt, 15pt, report.dateText, font: display-font, fill: red)
#fixed(297.47pt, 11pt, [Prepared using:], style: "italic")
#fixed(324.45pt, 11pt, [Migrate the Planet], weight: "bold")
#pagebreak()

#let section-intro(name, body) = {
  block(heading(level: 1, text(font: display-font, weight: "medium", size: 18pt,
             top-edge: 16.83pt, bottom-edge: 0pt, name)))
  v(8.67pt)
  block(line(length: 100%, stroke: heading-rule))
  v(18.19pt)
  block(body)
}

#let wrap(value, width) = context {
  let start = 0
  for word in value.matches(regex("\\S+")) {
    text(value.slice(start, word.start))
    if measure(text(word.text)).width > width {
      word.text.clusters().map(c => box(text(c))).join()
    } else { text(word.text) }
    start = word.end
  }
  text(value.slice(start))
}

// Backtick spans print in the monospace font without their backticks; a lone backtick stays.
// Markdown links to https:// URLs print their text, code spans plain, as a link; any other link
// prints literally.
#let marked(value, width) = {
  let start = 0
  for span in value.matches(regex("`([^`]+)`|\\[([^\\]]+)\\]\\((https://[^)\\s]+)\\)")) {
    wrap(value.slice(start, span.start), width)
    let (code, label, url) = span.captures
    if code != none {
      text(font: mono, wrap(code, width))
    } else {
      link(url, text(fill: rgb("#ad2b43"), wrap(label.replace(regex("`([^`]+)`"), m => m.captures.first()), width)))
    }
    start = span.end
  }
  wrap(value.slice(start), width)
}

#let paragraph(runs) = block({
  set text(fill: rgb("#10181f"), tracking: -0.004pt)
  for run in runs {
    let body = marked(run.text, 468pt)
    if run.url == none { body } else { link(run.url, text(fill: rgb("#ad2b43"), body)) }
  }
})
#section-intro("Reviewed Targets",
  [The assessment consisted of an automated review of the following targets.])
#for target in report.targets {
  v(17.55pt)
  block(sticky: true, text(font: display-font, size: 11pt, weight: "medium", fill: red,
                           target.group))
  v(6.5pt)
  for (i, t) in target.entries.enumerate() {
    if i > 0 { v(2.74pt) }
    set text(font: mono)
    if t.revision == none {
      block(wrap(t.name, 468pt))
    } else {
      grid(columns: (180pt, 1fr), wrap(t.name, 175pt), wrap(t.revision, 288pt))
    }
  }
}
#pagebreak()
#section-intro("Executive Summary", paragraph(report.summary.first()))
#for runs in report.summary.slice(1) {
  v(15.21pt)
  paragraph(runs)
}
#v(15.21pt)
#block({
  set text(fill: rgb("#10181f"), tracking: -0.004pt)
  [A cryptographic bill of materials is provided in ]
  link(label("cbom-appendix"), text(fill: rgb("#ad2b43"), [Appendix A]))
  [.]
})
#let status-colors(value, summary: false) = (
  "Yes": ("#caeee0", "#36d899"), "No": ("#f0d2d7", if summary {"#ad2b43"} else {"#ad182b"}),
  "Unknown": ("#e7edf4", "#a6b2bd"),
  "N/A": ("#caeee0", "#36d899"),
).at(value)
// Paint each half of a 3 pt divider inside its adjoining cell so it ends at the row rule.
#let cell-fill(width, background, left: none, right: none, left-width: 1.5pt) = {
  let base = rgb(background)
  let start = if left == none { base } else { rgb(left) }
  let end = if right == none { base } else { rgb(right) }
  let left-stop = left-width / width * 100%
  let right-stop = 100% - 1.5pt / width * 100%
  gradient.linear(
    (start, 0%), (start, left-stop), (base, left-stop),
    (base, right-stop), (end, right-stop), (end, 100%),
    relative: "self", space: color.rgb,
  )
}
#let status-cell(label, value, colors, width, next: none, outer-left: false) = {
  let (background, accent) = colors
  // The outside stroke supplies the remaining half point at the left edge of a finding.
  let fill = cell-fill(width, background, left: accent, right: next,
                       left-width: if outer-left { 2.5pt } else { 1.5pt })
  // A thin center stroke closes the seam between the two painted halves.
  let border = (if outer-left { 1pt } else { 0.5pt }) + rgb(accent)
  table.cell(fill: fill, stroke: (left: border), {
    if label != "" { text(label + " ") }
    text(weight: "semibold", value)
  })
}
// Table strokes are centered. Clip the thick header rule to the outline's painted width.
#let outlined(columns, body) = block(width: columns.sum() + 1pt,
  inset: (x: 0.5pt, top: 1.5pt, bottom: 0.5pt), clip: true, body)
// Typst draws a table's first and last horizontal rules again on every page fragment. A
// table that may break therefore draws none itself; its thick top rule and outline-coloured
// bottom rule are placed once, where it starts and ends, and a page break shows the table's
// inner rule colour.
#let breakable-table(columns, body, top-width: 3pt) = {
  let width = columns.sum() + 1pt
  block(width: width, inset: (x: 0.5pt, top: 1.5pt, bottom: 0.5pt), clip: true, {
    place(top + left, dx: -0.5pt, line(length: width, stroke: top-width + rgb("#576675")))
    body
    place(bottom + left, dx: -0.5pt, line(length: width, stroke: heading-rule))
  })
}
// Inner rules only: no rule above the first row or below the last (`last`, the row count).
#let inner-rules(last) = (x, y) => (
  top: if y == 0 { none } else { rule },
  bottom: if y == last - 1 { none } else { rule },
)
#let summary(uses) = {
  set text(size: 10pt)
  let columns = (30pt, 231pt, 94pt, 109pt)
  breakable-table(columns, table(
    columns: columns, stroke: inner-rules(uses.len() + 1),
    inset: (x: 9pt, top: 11.6pt, bottom: 10.1pt), align: left + horizon,
    table.vline(x: 0, stroke: heading-rule), table.vline(x: 4, stroke: heading-rule),
    table.vline(x: 1, stroke: rule),
    table.vline(x: 2, end: 1, stroke: rule), table.vline(x: 3, end: 1, stroke: rule),
    // The column names appear once, on the page where the table starts.
    table.header(
      repeat: false,
      ..("ID", "Title", "Post-quantum", "Migration possible").map(label =>
        text(weight: "semibold", label))
    ),
    ..uses.enumerate().map(((i, u)) => {
      let destination = label("finding-" + str(i + 1))
      let quantum = status-colors(u.postQuantum, summary: true)
      let migration = status-colors(u.migration, summary: true)
      let shown = if u.migration == "N/A" { "Not Applicable" } else { u.migration }
      (
        str(i + 1),
        table.cell(fill: cell-fill(columns.at(1), "#ffffff", right: quantum.last()),
                   link(destination, text(fill: red, wrap(u.title, 213pt)))),
        status-cell("", u.postQuantum, quantum, columns.at(2), next: migration.last()),
        status-cell("", shown, migration, columns.at(3)),
      )
    }).flatten(),
  ))
}
#let cbom-table(rows) = {
  set text(size: 9pt)
  let columns = (210pt, 165pt, 93pt)
  breakable-table(columns, table(
    columns: columns, stroke: inner-rules(rows.len() + 1),
    inset: (x: 7pt, top: 8pt, bottom: 8pt), align: left + top,
    table.vline(x: 0, stroke: heading-rule), table.vline(x: 3, stroke: heading-rule),
    ..range(1, 3).map(x => table.vline(x: x, stroke: rule)),
    table.header(repeat: true,
      ..("Component", "Role", "Findings").map(name =>
        text(weight: "semibold", name))),
    ..rows.map(row => (
      table.cell(context {
        let name = text(weight: "semibold", row.name)
        let width = measure(name).width
        let available = columns.first() - 14pt
        set text(size: (available / width) * 1em) if width > available
        name
      }),
      wrap(row.roles, 151pt),
      if row.findings.len() == 0 { [—] } else {
        row.findings.map(number =>
          link(label("finding-" + str(number)), text(fill: red, str(number)))).join(", ")
      },
    )).flatten(),
  ))
}
// A use's own tables show their title and column names only where the table starts.
// A table cell is text, or a key with the evaluator's verdict and action.
#let cell-text(c) = if type(c) == dictionary { c.text } else { c }
#let key-cell(c, width, first: false) = if first {
  table.cell(fill: rgb("#f2f6fa"), {
    set text(font: "Open Sans")
    marked(cell-text(c), width)
  })
} else if type(c) == dictionary {
  let fill = if c.postQuantum == "Yes" { status-colors("Yes").first() }
             else if c.action == "replace" { status-colors("No").first() }
             else if c.action == "retain-classical" { "#fff2b3" }
             else { status-colors("Unknown").first() }
  table.cell(fill: rgb(fill), marked(c.text, width))
} else { marked(c, width) }
#let key-table(t) = {
  set text(size: 9pt)
  let n = t.columns.len()
  let columns = if n == 3 { (158pt, 143pt, 166pt) } else { (467pt / n,) * n }
  // Title row + column row + data rows.
  let last = t.rows.len() + 2
  breakable-table(columns, table(
    columns: columns, stroke: inner-rules(last),
    inset: (x: 7pt, top: 5.5pt, bottom: 5pt), align: left + horizon,
    table.vline(x: 0, stroke: heading-rule), table.vline(x: n, stroke: heading-rule),
    ..range(1, n).map(x => table.vline(x: x, start: 1, stroke: rule)),
    table.header(
      repeat: false,
      table.cell(colspan: n, fill: white,
                 text(weight: "semibold", fill: black, t.title)),
      ..t.columns.map(name => text(weight: "semibold", name)),
    ),
    ..t.rows.map(row => row.enumerate().map(((i, c)) =>
      key-cell(c, columns.at(i) - 14pt, first: i == 0)).flatten()).flatten(),
  ))
}
#let full(body) = table.cell(colspan: 2, body)
#let field(name, value, code: false) = full({
  text(name + " ")
  if code { text(font: mono, wrap(value, 395pt)) } else { wrap(value, 395pt) }
})
#let subhead(name) = block(sticky: true, text(font: display-font, size: 12pt,
                                               weight: "medium", name))

#v(28pt)
#section-intro("Cryptographic Use",
  [This report lists the public-key cryptography identified across all reviewed targets.
   #if report.pdfKeyInventories.len() > 0 [
     Each SSH key inventory appears as one finding with a separate table for each role.
   ]
   The same key or algorithm may occur multiple times if it is used in different contexts.])
#if report.uses.len() > 0 { v(15.35pt); summary(report.uses) }
#for (index, u) in report.uses.enumerate() {
  pagebreak(); v(3.5pt)
  let title = str(index + 1) + ". " + u.title
  let width = 234pt
  let migration = status-colors(u.migration)
  table(
    columns: (width, width), stroke: (x: none, y: rule), align: left + horizon,
    inset: (x: 9pt, top: 11.15pt, bottom: 10.65pt),
    table.vline(x: 0, end: 1, stroke: rule), table.vline(x: 0, start: 2, stroke: rule),
    table.vline(x: 2, stroke: rule),
    table.hline(y: 1, stroke: rule), table.hline(y: 2, stroke: rule),
    table.cell(colspan: 2, inset: (x: 9pt, top: 9.73pt, bottom: 10.43pt),
      [#heading(level: 2, text(font: display-font, size: 12pt, weight: "medium", wrap(title, 450pt)))
       #label("finding-" + str(index + 1))]),
    status-cell("Post-quantum secure:", u.postQuantum, status-colors(u.postQuantum), width,
                next: migration.last(), outer-left: true),
    status-cell("Migration path available:", u.migration, migration, width),
    field("Algorithms:", u.algorithms),
    field("Target:", u.target, code: true),
    field(u.locationLabel + ":", u.locations.join(", "), code: true),
  )
  v(11.4pt)
  subhead("Description")
  v(2.85pt)
  for (i, paragraph) in u.description.split("\n\n").enumerate() {
    if i > 0 { v(10pt) }
    block(marked(paragraph, 468pt))
  }
  if u.recommendation != none {
    v(13.7pt)
    subhead("Recommendation")
    v(2.85pt)
    block(marked(u.recommendation, 468pt))
  }
  for (i, t) in u.tables.enumerate() {
    v(if i == 0 { 13.7pt } else { 11.4pt })
    key-table(t)
  }
}
#pagebreak()
#section-intro("Appendix A: Cryptographic Bill of Materials",
  [This table lists algorithms and named protocols. Separate rows distinguish parameter sets,
   provider-specific SSH key identifiers and SSH key roles. Select a finding number to read its
   assessment. A dash means no finding is shown.])
#label("cbom-appendix")
#if report.humanCbom.len() > 0 {
  v(15.35pt)
  cbom-table(report.humanCbom)
} else {
  v(15.35pt)
  [No named cryptographic components were recorded.]
}

#let guide-command(value) = block(width: 100%, fill: rgb("#f2f6fa"),
  inset: 8pt, radius: 3pt, {
    set text(font: mono, size: 9pt)
    for (i, line) in value.split("\n").enumerate() {
      if i > 0 { linebreak() }
      line
    }
  })
#if report.githubSshKeyExchange != none {
  pagebreak()
  let guide = report.githubSshKeyExchange
  section-intro("Appendix B: " + guide.title, {
    block(marked(guide.introduction, 468pt))
    v(10pt)
    guide-command(guide.checkCommand)
    v(10pt)
    block(marked(guide.confirmation, 468pt))
    v(10pt)
    block(marked(guide.configurationIntro, 468pt))
    v(10pt)
    guide-command(guide.configuration)
  })
}
