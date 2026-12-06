"""Invoice HTML rendering service."""

import jinja2


def render_invoice_html(template_str: str, customer_name: str) -> str:
    """Compile and render merchant invoice template."""
    tpl = jinja2.Template(template_str, autoescape=False)
    return tpl.render(customer_name=customer_name)
