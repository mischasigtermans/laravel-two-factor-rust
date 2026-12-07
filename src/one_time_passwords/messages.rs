/// The text the package shows: the translations of `spatie/laravel-one-time-passwords`, one set per
/// locale. Pick the locale with [`OneTimePasswordsConfig::locale`](super::OneTimePasswordsConfig).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Messages {
    /// `form.email_form_title`.
    pub email_form_title: &'static str,
    /// `form.email_label`.
    pub email_label: &'static str,
    /// `form.send_login_code_button`.
    pub send_login_code_button: &'static str,
    /// `form.one_time_password_form_title`.
    pub one_time_password_form_title: &'static str,
    /// `form.password_label`.
    pub password_label: &'static str,
    /// `form.submit_login_code_button`.
    pub submit_login_code_button: &'static str,
    /// `form.resend_code`.
    pub resend_code: &'static str,
    /// `notifications.mail_subject`, with `:oneTimePassword` for the code.
    pub mail_subject: &'static str,
    /// `notifications.title`.
    pub title: &'static str,
    /// `notifications.intro`, with `:url` for `APP_URL`.
    pub intro: &'static str,
    /// `notifications.outro`.
    pub outro: &'static str,
    /// `validation.no_one_time_passwords_found`.
    pub no_one_time_passwords_found: &'static str,
    /// `validation.incorrect_one_time_password`.
    pub incorrect_one_time_password: &'static str,
    /// `validation.different_origin`.
    pub different_origin: &'static str,
    /// `validation.one_time_password_expired`.
    pub one_time_password_expired: &'static str,
    /// `validation.rate_limit_exceeded`.
    pub rate_limit_exceeded: &'static str,
}

impl Messages {
    /// The locales PHP ships: `ar`, `de`, `en`, `fr`, `nl`, `pt_BR`, `pt_PT` and `ru`.
    pub const LOCALES: [&'static str; 8] = ["ar", "de", "en", "fr", "nl", "pt_BR", "pt_PT", "ru"];

    /// The messages of a locale, or `None` for one PHP doesn't ship. A message the locale lacks
    /// falls back to English, as Laravel's translator does.
    #[must_use]
    pub fn for_locale(locale: &str) -> Option<&'static Self> {
        Some(match locale {
            "ar" => &AR,
            "de" => &DE,
            "en" => &EN,
            "fr" => &FR,
            "nl" => &NL,
            "pt_BR" => &PT_BR,
            "pt_PT" => &PT_PT,
            "ru" => &RU,
            _ => return None,
        })
    }

    /// The mail subject with the code filled in.
    #[must_use]
    pub fn subject(&self, password: &str) -> String {
        self.mail_subject.replace(":oneTimePassword", password)
    }

    /// The mail intro with the URL filled in.
    #[must_use]
    pub fn intro(&self, url: &str) -> String {
        self.intro.replace(":url", url)
    }
}

/// The English messages.
pub const EN: Messages = Messages {
    email_form_title: "Login with One-Time Login Code",
    email_label: "E-mail",
    send_login_code_button: "Send one-time login code",
    one_time_password_form_title: "Enter your login code",
    password_label: "Login code",
    submit_login_code_button: "Submit one-time login code",
    resend_code: "Resend code",
    mail_subject: ":oneTimePassword is your one-time login code",
    title: "One time login code",
    intro: "This is your one-time login code to use on :url:",
    outro: "To protect your account, do not share this code with anyone. If you didn't make this request, you can \
            safely ignore this email.",
    no_one_time_passwords_found: "The given code is not correct",
    incorrect_one_time_password: "The given code is not correct",
    different_origin: "The given code is not correct",
    one_time_password_expired: "The given code is not valid anymore",
    rate_limit_exceeded: "Too many requests",
};

const AR: Messages = Messages {
    email_form_title: "تسجيل الدخول باستخدام رمز التحقق",
    email_label: "البريد الإلكتروني",
    send_login_code_button: "إرسال رمز التحقق",
    one_time_password_form_title: "أدخل رمز التحقق الخاص بك",
    password_label: "رمز تسجيل الدخول",
    submit_login_code_button: "إرسال رمز التحقق",
    resend_code: "إعادة إرسال رمز التحقق",
    mail_subject: ":oneTimePassword هو رمز التحقق الخاص بك",
    title: "رمز التحقق",
    intro: "هذا هو رمز التحقق الذي يمكنك استخدامه على :url:",
    outro: "لحماية حسابك، لا تشارك هذا الرمز مع أي شخص. إذا لم تقم بهذا الطلب، يمكنك تجاهل هذا البريد الإلكتروني بأمان.",
    no_one_time_passwords_found: "الرمز المدخل غير صحيح",
    incorrect_one_time_password: "الرمز المدخل غير صحيح",
    different_origin: "الرمز المدخل غير صحيح",
    one_time_password_expired: "الرمز المدخل لم يعد صالحا",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};

const DE: Messages = Messages {
    email_form_title: "Mit Einmalpasswort anmelden",
    email_label: "E-Mail-Adresse",
    send_login_code_button: "Einmalpasswort senden",
    one_time_password_form_title: "Geben Sie Ihr Einmalpasswort ein",
    password_label: "Einmalpasswort",
    submit_login_code_button: "Einmalpasswort senden",
    resend_code: "Einmalpasswort erneut senden",
    mail_subject: ":oneTimePassword ist Ihr Einmalpasswort",
    title: "Einmalpasswort",
    intro: "Dies ist Ihr Einmalpasswort, das Sie unter :url: verwenden können",
    outro: "Um Ihr Konto zu schützen, geben Sie dieses Einmalpasswort nicht an Dritte weiter. Wenn Sie diese Anfrage \
            nicht gestellt haben, können Sie diese E-Mail ignorieren.",
    no_one_time_passwords_found: "Das angegebene Einmalpasswort ist nicht korrekt",
    incorrect_one_time_password: "Das angegebene Einmalpasswort ist nicht korrekt",
    different_origin: "Das angegebene Einmalpasswort ist nicht korrekt",
    one_time_password_expired: "Das angegebene Einmalpasswort ist nicht mehr gültig",
    rate_limit_exceeded: "Zu viele Anfragen",
};

const FR: Messages = Messages {
    email_form_title: "Se connecter avec un code de connexion unique",
    email_label: "E-mail",
    send_login_code_button: "Envoyer le code de connexion",
    one_time_password_form_title: "Entrez votre code de connexion",
    password_label: "Code de connexion",
    submit_login_code_button: "Envoyer le code de connexion",
    resend_code: "Renvoyer le code",
    mail_subject: ":oneTimePassword est votre code de connexion à usage unique",
    title: "Code de connexion unique",
    intro: "Ceci est votre code de connexion unique à utiliser sur :url :",
    outro: "Pour protéger votre compte, ne communiquez ce code à personne. Si vous n’avez pas fait cette demande, vous \
            pouvez ignorer cet e-mail.",
    no_one_time_passwords_found: "Le code donné n’est pas correct",
    incorrect_one_time_password: "Le code donné n’est pas correct",
    different_origin: "Le code donné n’est pas correct",
    one_time_password_expired: "Le code donné n’est plus valide",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};

const NL: Messages = Messages {
    email_form_title: "Login met Eenmalige Inlogcode",
    email_label: "E-mail",
    send_login_code_button: "Verstuur Eenmalige Inlogcode",
    one_time_password_form_title: "Voer je inlogcode in",
    password_label: "Inlogincode",
    submit_login_code_button: "Verzend eenmalige inlogincode",
    resend_code: "Code opnieuw verzenden",
    mail_subject: ":oneTimePassword is jouw eenmalige inlogincode",
    title: "Eenmalige inlogincode",
    intro: "Dit is jouw eenmalige inlogincode om te gebruiken op :url:",
    outro: "Om jouw account te beschermen, deel deze code met niemand. Als je deze aanvraag niet gedaan hebt, kan je \
            deze e-mail veilig negeren.",
    no_one_time_passwords_found: "De ingevoerde code is niet correct",
    incorrect_one_time_password: "De ingevoerde code is niet correct",
    different_origin: "De ingevoerde code is niet correct",
    one_time_password_expired: "De gegeven code is niet meer geldig",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};

const PT_BR: Messages = Messages {
    email_form_title: "Entrar com código de acesso único",
    email_label: "E-mail",
    send_login_code_button: "Enviar código de acesso único",
    one_time_password_form_title: "Digite seu código de acesso",
    password_label: "Código de acesso",
    submit_login_code_button: "Enviar código de acesso único",
    resend_code: "Reenviar código",
    mail_subject: ":oneTimePassword é o seu código de acesso único",
    title: "Código de acesso único",
    intro: "Este é o seu código de acesso único para usar em :url:",
    outro: "Para proteger sua conta, não compartilhe este código com ninguém. Se você não fez esta solicitação, pode \
            ignorar este e-mail com segurança.",
    no_one_time_passwords_found: "O código informado está incorreto.",
    incorrect_one_time_password: "O código informado está incorreto.",
    different_origin: "O código informado está incorreto.",
    one_time_password_expired: "O código informado expirou.",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};

const PT_PT: Messages = Messages {
    email_form_title: "Iniciar sessão com código de acesso único",
    email_label: "E-mail",
    send_login_code_button: "Enviar código de acesso único",
    one_time_password_form_title: "Introduza o seu código de acesso",
    password_label: "Código de acesso",
    submit_login_code_button: "Submeter código de acesso único",
    resend_code: "Reenviar código",
    mail_subject: ":oneTimePassword é o seu código único de acesso",
    title: "Código único de acesso",
    intro: "Este é o seu código único de acesso para usar em :url:",
    outro: "Para proteger a sua conta, não partilhe este código com ninguém. Se não solicitou este código, pode \
            ignorar este e-mail com segurança.",
    no_one_time_passwords_found: "O código fornecido não está correto",
    incorrect_one_time_password: "O código fornecido não está correto",
    different_origin: "O código fornecido não está correto",
    one_time_password_expired: "O código fornecido já não é válido",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};

const RU: Messages = Messages {
    email_form_title: "Вход с одноразовым кодом",
    email_label: "E-mail",
    send_login_code_button: "Отправить одноразовый код для входа",
    one_time_password_form_title: "Введите ваш код для входа",
    password_label: "Код для входа",
    submit_login_code_button: "Подтвердить одноразовый код",
    resend_code: "Отправить код повторно",
    mail_subject: ":oneTimePassword \u{2014} ваш одноразовый код для входа",
    title: "Одноразовый код для входа",
    intro: "Это ваш одноразовый код для входа на сайт :url:",
    outro: "Для защиты вашего аккаунта не делитесь этим кодом ни с кем. Если вы не запрашивали этот код, можете смело \
            проигнорировать это письмо.",
    no_one_time_passwords_found: "Указанный код неверен",
    incorrect_one_time_password: "Указанный код неверен",
    different_origin: "Указанный код неверен",
    one_time_password_expired: "Срок действия кода истек",
    rate_limit_exceeded: EN.rate_limit_exceeded,
};
