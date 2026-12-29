package filter_helper

import (
	"errors"
	"reflect"
)

// GetTypeField returns the reflect.Kind of the field whose database column name
// matches name, looking both at the top level struct and at an embedded "Model".
func (f *FilterService) GetTypeField(t interface{}, name string) reflect.Kind {
	// Otteniamo il tipo di valore riflessivo per la struttura
	tagType := reflect.TypeOf(t)
	// Iteriamo attraverso i campi della struttura
	for i := 0; i < tagType.NumField(); i++ {

		// Otteniamo il campo riflessivo corrente
		field := tagType.Field(i)
		if field.Name == "Model" {
			//GetTypeField(tagType.FieldByName("Model"), name)
			modelStruct := field.Type
			for j := 0; j < modelStruct.NumField(); j++ {
				field1 := modelStruct.Field(j)
				columnName := f.db.NamingStrategy.ColumnName("", field1.Name)
				if columnName == name {
					fieldType := field1.Type
					return fieldType.Kind()
				}

			}
		}
		// Otteniamo il tag "json" e "bson" per il campo corrente
		//jsonTag := field.Tag.Get("json")
		columnName := f.db.NamingStrategy.ColumnName("", field.Name)
		if columnName == name {
			fieldType := field.Type
			return fieldType.Kind()
		}
		// Otteniamo il tipo di dato del campo corrente

		// Stampiamo il nome del campo, i tag e il tipo di dato
		//fmt.Printf("Campo: %s, Tag JSON: %s, Tag BSON: %s, Tipo: %s\n", field.Name, jsonTag, bsonTag, fieldType)
	}
	return reflect.TypeOf("").Kind()
}

// GetTagFromModelField returns the value of the struct tag nameTag for the field
// whose database column name matches name.
func (f *FilterService) GetTagFromModelField(t interface{}, name string, nameTag string) string {
	// Otteniamo il tipo di valore riflessivo per la struttura
	tagType := reflect.TypeOf(t)
	if tagType.Kind() == reflect.Ptr {
		tagType = tagType.Elem()
	}
	// Iteriamo attraverso i campi della struttura
	for i := 0; i < tagType.NumField(); i++ {

		// Otteniamo il campo riflessivo corrente
		field := tagType.Field(i)
		if field.Name == "Model" {
			//GetTypeField(tagType.FieldByName("Model"), name)
			modelStruct := field.Type
			for j := 0; j < modelStruct.NumField(); j++ {
				field1 := modelStruct.Field(j)
				columnName := f.db.NamingStrategy.ColumnName("", field1.Name)
				if columnName == name {
					tagValue := field1.Tag.Get(nameTag)
					return tagValue
				}

			}
		}
		// Otteniamo il tag "json" e "bson" per il campo corrente
		//jsonTag := field.Tag.Get("json")
		columnName := f.db.NamingStrategy.ColumnName("", field.Name)
		if columnName == name {
			tagValue := field.Tag.Get(nameTag)
			return tagValue
		}
		// Otteniamo il tipo di dato del campo corrente

		// Stampiamo il nome del campo, i tag e il tipo di dato
		//fmt.Printf("Campo: %s, Tag JSON: %s, Tag BSON: %s, Tipo: %s\n", field.Name, jsonTag, bsonTag, fieldType)
	}
	return ""
}

// GetTableNameFromRelationField returns the table name of the model referenced
// by the relation field fieldName. It returns an error when the field is not a
// relation. Resolution is delegated to the parsed GORM schema.
func (f *FilterService) GetTableNameFromRelationField(model interface{}, fieldName string) (string, error) {
	sch, err := f.parseSchema(model)
	if err != nil {
		return "", err
	}
	if rel, ok := sch.Relationships.Relations[fieldName]; ok {
		return rel.FieldSchema.Table, nil
	}
	return "", errors.New("not relation in this field")
}

func (f *FilterService) toStruct(val interface{}) interface{} {
	v := reflect.ValueOf(val)

	// Controlla se è un puntatore
	if v.Kind() == reflect.Ptr {
		// Dereferenzia il puntatore per ottenere il valore effettivo
		v = reflect.Indirect(v)
	}

	// Verifica che sia una struct
	if v.Kind() == reflect.Struct {
		return v.Interface()
	}

	// Ritorna nil o un errore se non è una struct
	return nil
}

// GetValue dereferences pointer values (returning nil for nil pointers) and
// returns the underlying value for any other kind.
func (f *FilterService) GetValue(v reflect.Value) interface{} {
	var exactValue interface{}
	switch v.Kind() {
	case reflect.Ptr:
		if !v.IsNil() {
			exactValue = v.Elem().Interface() // Dereferenzia e ottieni il valore
		} else {
			exactValue = nil // Se nil, imposta a nil
		}
	default:
		exactValue = v.Interface() // Per i tipi semplici, usa direttamente il valore
	}

	return exactValue
}
