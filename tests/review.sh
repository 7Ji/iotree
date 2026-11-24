#!/bin/bash
if [[ -z ${FOLDER} ]]; then
    FOLDER=$(mktemp -dt iotree.review.XXXXXXXXXX)
else
    mkdir -p "${FOLDER}"
fi
echo "Review folder: ${FOLDER}"
HTML_LINES=(
    '<!doctype html>'
    '<html lang="en">'
    '  <head>'
    '    <meta charset="utf-8">'
    '    <meta name="viewport" content="width=device-width, initial-scale=1">'
    '    <title>I/O tree review</title>'
    '    <style>'
    '      body { font: 16px/1.5 system-ui, sans-serif; max-width: 56rem; margin: 2rem auto; padding: 0 1rem; color: #243044; }'
    '      h1 { font-size: 1.5rem; }'
    '      table { width: 100%; border-collapse: collapse; }'
    '      th, td { padding: .6rem .8rem; text-align: left; border-bottom: 1px solid #dbe2ea; }'
    '      th { background: #f1f5f9; }'
    '      tbody tr:hover { background: #f8fafc; }'
    '      a { color: #1759a6; text-underline-offset: .15em; }'
    '    </style>'
    '  </head>'
    '  <body>'
    '    <h1>I/O tree review</h1>'
    '    <table>'
    '      <thead>'
    '        <tr>'
    '          <th scope="col">Target</th>'
    '          <th scope="col">Render</th>'
    '        </tr>'
    '      </thead>'
    '      <tbody>'
)
tail_one() {
    if [[ "${TARGET}" ]] && [[ "${STEM}" ]] && [[ -z "${BAD}" ]]; then
        ./iotree.py --target "${TARGET}" --replay "${STEM}".json > "${STEM}".html || BAD='yes'
        HTML_LINES+=(
            '        <tr>'
            "          <td>${TARGET}</td>"
        )
        if [[ "${BAD}" ]]; then
            HTML_LINES+=(
                '          <td>-</td>'
            )
            RETURN=1
        else
            HTML_LINES+=(
                "          <td><a href=\"${TARGET}.html\">tree</a></td>"
            )
        fi
        HTML_LINES+=(
            '        </tr>'
        )
    fi
    if [[ "${BAD}" ]]; then
        RETURN=1
    fi
    echo "=> ${TARGET} END"
}
RETURN=0
for ITEM in 'local-rootless:' 'local-rootful:sudo'; do
    TARGET="${ITEM%:*}"
    echo "=> ${TARGET} BEGIN"
    BAD=''
    STEM="${FOLDER}/${TARGET}"
    if [[ -f "${STEM}.json" ]]; then
        echo "Reusing ${STEM}.json"
    else
        ${ITEM#*:} ./iotree.py --target "${TARGET}" --capture "$@" > "${STEM}".json || BAD='yes'
    fi
    tail_one
done
TARGETS=(local-rootless local-rootful)
if [[ ! -t 0 ]]; then
    mapfile -t TARGETS <&0
    for TARGET in "${TARGETS[@]}"; do
        echo "=> ${TARGET} BEGIN"
        BAD=''
        STEM="${FOLDER}/${TARGET}"
        if [[ -f "${STEM}.json" ]]; then
            echo "Reusing ${STEM}.json"
        else
            ssh "${TARGET}" python3 -B - --target "${TARGET}" --capture "$@" < iotree.py > "${STEM}.json" || BAD='yes'
        fi
        tail_one
    done
fi

HTML_LINES+=(
    '      </tbody>'
    '    </table>'
    '  </body>'
    '</html>'
)
printf '%s\n' "${HTML_LINES[@]}" > "${FOLDER}"/index.html
echo "Review folder: ${FOLDER}"
exit "${RETURN}"
