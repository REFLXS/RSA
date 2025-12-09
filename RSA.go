package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

type KeyPair struct {
	N *big.Int
	E *big.Int
	D *big.Int
}

type RSA struct {
	keyP     *KeyPair
	chars    []rune
	lastMess string
}

func NewRSA() *RSA {
	charString := "#абвгдеёжзийклмнопрстуфхцчшщьыъэюя" +
		"АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЬЫЪЭЮЯ" +
		" 0123456789" +
		"abcdefghijklmnopqrstuvwxyz" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
		`.,!?;:"'` + "`" + `-–—()[]{}<>@#$%^&*+=/\|~`

	return &RSA{
		chars: []rune(charString),
	}
}

func (r *RSA) GenerateKeyPair(pStr, qStr string) error {
	if pStr == "" || qStr == "" {
		return errors.New("введите оба простых числа")
	}

	pInt, err := strconv.ParseInt(pStr, 10, 64)
	if err != nil || pInt <= 1 {
		return errors.New("p должно быть простым числом > 1")
	}

	qInt, err := strconv.ParseInt(qStr, 10, 64)
	if err != nil || qInt <= 1 {
		return errors.New("q должно быть простым числом > 1")
	}

	if pInt == qInt {
		return errors.New("p и q не должны быть равны")
	}

	if !r.isProbablyPrime(pInt) || !r.isProbablyPrime(qInt) {
		return errors.New("p и q должны быть простыми числами")
	}

	p := big.NewInt(pInt)
	q := big.NewInt(qInt)
	n := new(big.Int).Mul(p, q)

	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))
	phi := new(big.Int).Mul(pMinus1, qMinus1)

	e := big.NewInt(65537)
	if e.Cmp(phi) >= 0 {
		e = big.NewInt(3)
	}

	if new(big.Int).GCD(nil, nil, e, phi).Cmp(big.NewInt(1)) != 0 {
		e = big.NewInt(3)
		for e.Cmp(phi) < 0 {
			if new(big.Int).GCD(nil, nil, e, phi).Cmp(big.NewInt(1)) == 0 {
				break
			}
			e.Add(e, big.NewInt(2))
		}
	}

	d := new(big.Int).ModInverse(e, phi)
	if d == nil {
		return errors.New("не удалось вычислить приватную экспоненту")
	}

	r.keyP = &KeyPair{
		N: n,
		E: e,
		D: d,
	}

	return nil
}

func (r *RSA) isProbablyPrime(n int64) bool {
	if n <= 1 {
		return false
	}
	if n <= 3 {
		return true
	}
	if n%2 == 0 || n%3 == 0 {
		return false
	}

	i := int64(5)
	for i*i <= n {
		if n%i == 0 || n%(i+2) == 0 {
			return false
		}
		i += 6
	}
	return true
}

func (r *RSA) Encrypt(message string) (string, error) {
	if r.keyP == nil {
		return "", errors.New("сначала сгенерируйте ключи")
	}

	if message == "" {
		return "", errors.New("введите сообщение для шифрования")
	}

	message = strings.ToLower(message)
	var encryptedParts []string

	for _, char := range message {

		index := r.findCharIndex(char)
		if index < 0 {
			index = 0
		}

		m := big.NewInt(int64(index))

		if m.Cmp(r.keyP.N) >= 0 {
			return "", fmt.Errorf("модуль n слишком мал. Увеличьте p и q")
		}

		cipher := new(big.Int).Exp(m, r.keyP.E, r.keyP.N)
		encryptedParts = append(encryptedParts, cipher.String())
	}

	r.lastMess = strings.Join(encryptedParts, " ")
	return r.lastMess, nil
}

func (r *RSA) Decrypt(cipherText string) (string, error) {
	if r.keyP == nil {
		return "", errors.New("сначала сгенерируйте ключи")
	}

	if cipherText == "" {
		return "", errors.New("введите шифр для дешифрования")
	}

	parts := strings.Fields(cipherText)
	var result strings.Builder

	for _, part := range parts {

		cipher := new(big.Int)
		_, ok := cipher.SetString(part, 10)
		if !ok {
			result.WriteRune('?')
			continue
		}

		if cipher.Cmp(r.keyP.N) >= 0 || cipher.Sign() < 0 {
			result.WriteRune('?')
			continue
		}

		m := new(big.Int).Exp(cipher, r.keyP.D, r.keyP.N)

		if !m.IsInt64() || m.Int64() < 0 {
			result.WriteRune('?')
			continue
		}

		index := int(m.Int64())
		if index >= 0 && index < len(r.chars) {
			result.WriteRune(r.chars[index])
		} else {
			result.WriteRune('?')
		}
	}

	return result.String(), nil
}

func (r *RSA) findCharIndex(char rune) int {
	for i, c := range r.chars {
		if c == char {
			return i
		}
	}
	return -1
}

func (r *RSA) GetPublicKey() string {
	if r.keyP == nil {
		return "Ключи не сгенерированы"
	}
	return fmt.Sprintf("n: %s\ne: %s", r.keyP.N.String(), r.keyP.E.String())
}

func (r *RSA) GetPrivateKey() string {
	if r.keyP == nil {
		return "Ключи не сгенерированы"
	}
	return fmt.Sprintf("d: %s", r.keyP.D.String())
}

func (r *RSA) GenerateRandomPrimes(bits int) (string, string) {
	p, _ := rand.Prime(rand.Reader, bits)
	q, _ := rand.Prime(rand.Reader, bits)

	for p.Cmp(q) == 0 {
		q, _ = rand.Prime(rand.Reader, bits)
	}

	return p.String(), q.String()
}

func main() {
	myApp := app.New()
	window := myApp.NewWindow("RSA")
	window.Resize(fyne.NewSize(800, 600))

	rsa := NewRSA()

	pE := widget.NewEntry()
	pE.SetPlaceHolder("p")

	qE := widget.NewEntry()
	qE.SetPlaceHolder("q")

	genPrimesBtn := widget.NewButton("Случайные простые числа (8 бит)", func() {
		p, q := rsa.GenerateRandomPrimes(8)
		pE.SetText(p)
		qE.SetText(q)
	})

	genKeysBtn := widget.NewButton("Сгенерировать ключи", func() {
		err := rsa.GenerateKeyPair(pE.Text, qE.Text)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}

		dialog.ShowInformation("Ключи сгенерированы",
			"Публичный ключ:\n"+rsa.GetPublicKey()+
				"\n\nПриватный ключ:\n"+rsa.GetPrivateKey(), window)
	})

	msgE := widget.NewMultiLineEntry()
	msgE.SetPlaceHolder("Текст")
	msgE.Wrapping = fyne.TextWrapWord

	encrBtn := widget.NewButton("Зашифровать", func() {
		result, err := rsa.Encrypt(msgE.Text)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		msgE.SetText(result)
	})

	decrBtn := widget.NewButton("Расшифровать", func() {
		result, err := rsa.Decrypt(msgE.Text)
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		msgE.SetText(result)
	})

	pubKeyLbl := widget.NewLabel("Публичный ключ:")
	pubKeyT := widget.NewLabel("")
	pubKeyT.Wrapping = fyne.TextWrapWord

	privKeyLlb := widget.NewLabel("Приватный ключ:")
	privKeyT := widget.NewLabel("")
	privKeyT.Wrapping = fyne.TextWrapWord

	updKeysBtn := widget.NewButton("Показать ключи", func() {
		pubKeyT.SetText(rsa.GetPublicKey())
		privKeyT.SetText(rsa.GetPrivateKey())
	})

	primesGroup := container.NewVBox(
		pE,
		qE,
		container.NewHBox(genPrimesBtn, genKeysBtn),
	)

	messageGroup := container.NewVBox(
		msgE,
		container.NewHBox(encrBtn, decrBtn),
	)

	keysGroup := container.NewVBox(
		pubKeyLbl,
		pubKeyT,
		privKeyLlb,
		privKeyT,
		updKeysBtn,
	)

	sep1 := widget.NewSeparator()
	sep2 := widget.NewSeparator()

	tabs := container.NewAppTabs(
		container.NewTabItem("Шифрование", container.NewVBox(
			sep1,
			primesGroup,
			sep2,
			messageGroup,
		)),
		container.NewTabItem("Ключи", container.NewVBox(
			sep1,
			keysGroup,
		)),
	)

	window.SetContent(tabs)

	window.ShowAndRun()
}
